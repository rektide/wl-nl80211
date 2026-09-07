// SPDX-License-Identifier: MIT

use super::{filter::Selection, output, record::*};
use anyhow::Context;
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::AsyncWrite,
    sync::{mpsc, watch},
};

#[derive(Clone, Debug)]
pub struct Stop {
    pub reason: &'static str,
    pub detail: Option<String>,
}
impl Stop {
    pub fn new(reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: Some(detail.into()),
        }
    }
}

#[derive(Default)]
pub struct Shared {
    pub phase: AtomicU8,
    pub received: AtomicU64,
    pub filtered: AtomicU64,
}
impl Shared {
    pub fn phase(&self) -> Phase {
        match self.phase.load(Ordering::Acquire) {
            1 => Phase::SubscriptionReady,
            2 => Phase::CommandAccepted,
            _ => Phase::SetupPending,
        }
    }
}

pub struct Ingress {
    pub time: U64,
    pub observation: Observation,
}
pub struct Inputs {
    pub events: mpsc::Receiver<Ingress>,
    pub fault: watch::Receiver<Option<Stop>>,
}
pub struct Setup {
    pub accepted: bool,
    pub detail: String,
    pub acknowledgement: Option<RawMessage>,
}

pub fn report_fault(sender: &watch::Sender<Option<Stop>>, stop: Stop) {
    sender.send_if_modified(|current| {
        if current.is_some() {
            false
        } else {
            *current = Some(stop);
            true
        }
    });
}

pub struct Running {
    pub session: Session,
    pub limits: Limits,
    pub delivery: Delivery,
    pub shared: Arc<Shared>,
    pub recorded: u64,
    pub matched: u64,
    pub early: u64,
}

pub fn enqueue(
    sender: &mpsc::Sender<Ingress>,
    fault: &watch::Sender<Option<Stop>>,
    event: Ingress,
) -> bool {
    match sender.try_send(event) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            report_fault(fault, Stop::new("queue_overflow", "bounded application queue full; capture stopped, one or more observations unavailable"));
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

impl Running {
    pub async fn observation<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        event: Ingress,
    ) -> anyhow::Result<()> {
        let matched = event.observation.selection == Selection::Match;
        let early = event.observation.phase == Phase::SetupPending;
        output::write(
            writer,
            &self.session.record(
                event.time,
                Event::Observation(Box::new(event.observation)),
            ),
        )
        .await?;
        self.recorded += 1;
        self.matched += u64::from(matched);
        self.early += u64::from(early);
        Ok(())
    }
}

/// Example-local lifecycle, also driven by socket-free scripted inputs in
/// tests. No success is inferred from stream closure: setup must return
/// acceptance evidence (membership syscall or a successful registration ACK).
pub async fn supervise<W, S, C>(
    state: &mut Running,
    writer: &mut W,
    inputs: &mut Inputs,
    setup: S,
    cancel: C,
) -> anyhow::Result<Stop>
where
    W: AsyncWrite + Unpin,
    S: Future<Output = Setup>,
    C: Future<Output = std::io::Result<()>>,
{
    let duration = tokio::time::sleep(Duration::from_millis(
        state.limits.duration_ms.into(),
    ));
    let setup_timeout = tokio::time::sleep(Duration::from_millis(
        state.limits.registration_timeout_ms.into(),
    ));
    tokio::pin!(duration, setup_timeout, setup, cancel);
    let mut setup_done = false;
    loop {
        if let Some(stop) = inputs.fault.borrow().clone() {
            return Ok(stop);
        }
        if state.recorded >= u64::from(state.limits.max_events) {
            return Ok(Stop::new(
                "event_limit",
                if setup_done {
                    "record limit reached"
                } else {
                    "record limit reached before setup confirmation"
                },
            ));
        }
        tokio::select! {
            biased;
            result = &mut cancel => return Ok(match result { Ok(()) => Stop::new("cancelled", "Ctrl-C/cancellation requested"), Err(e) => Stop::new("cancellation_error", e.to_string()) }),
            _ = &mut duration => return Ok(Stop::new("duration_limit", if setup_done { "capture duration elapsed" } else { "duration elapsed before setup confirmation" })),
            _ = &mut setup_timeout, if !setup_done => return Ok(Stop::new("setup_timeout", "no setup confirmation before deadline")),
            changed = inputs.fault.changed() => {
                if changed.is_err() { return Ok(Stop::new("transport_ended", "all transport status senders closed")); }
            }
            result = &mut setup, if !setup_done => {
                let accepted = result.accepted;
                output::write(writer, &state.session.record(host_now()?, Event::Setup {
                    operation: match state.delivery { Delivery::Mlme => "mlme_membership", Delivery::RegisteredRx => "register_frame" }.into(),
                    accepted, detail: Some(result.detail), acknowledgement: result.acknowledgement,
                })).await?;
                if !accepted { return Ok(Stop::new("setup_failed", "command/membership was not confirmed; ownership not acquired by assumption")); }
                setup_done = true;
                state.shared.phase.store(match state.delivery { Delivery::Mlme => 1, Delivery::RegisteredRx => 2 }, Ordering::Release);
            }
            event = inputs.events.recv() => match event {
                Some(event) => state.observation(writer, event).await?,
                None => return Ok(Stop::new("transport_ended", "unsolicited receiver ended")),
            }
        }
    }
}

/// Call after stopping ingress/connection. Drain at most the bounded queued
/// tail within one output budget; then write terminal counters. On any output
/// failure do not pretend the recording has a complete terminal record.
pub async fn finish<W: AsyncWrite + Unpin>(
    state: &mut Running,
    writer: &mut W,
    inputs: &mut Inputs,
    stop: &Stop,
) -> anyhow::Result<()> {
    tokio::time::timeout(output::IO_TIMEOUT, async {
        while state.recorded < u64::from(state.limits.max_events) {
            match inputs.events.try_recv() {
                Ok(event) => state.observation(writer, event).await?,
                Err(_) => break,
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("queued-tail output timeout; incomplete recording")??;
    output::write(
        writer,
        &state.session.record(
            host_now()?,
            Event::End {
                reason: stop.reason.into(),
                detail: stop.detail.clone(),
                received: U64(state.shared.received.load(Ordering::Relaxed)),
                recorded: U64(state.recorded),
                matched: U64(state.matched),
                early: U64(state.early),
                filtered: U64(state.shared.filtered.load(Ordering::Relaxed)),
                discarded_backlog: U64(inputs.events.len() as u64),
            },
        ),
    )
    .await?;
    output::flush(writer).await
}
