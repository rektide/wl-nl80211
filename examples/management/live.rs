// SPDX-License-Identifier: MIT

use super::{
    filter::{Filter, Selection},
    lifecycle::*,
    output,
    record::*,
    Capture,
};
use anyhow::ensure;
use futures::{Stream, StreamExt};
use genetlink::message::map_to_rawgenlmsg;
use netlink_sys::{AsyncSocket, SocketAddr};
use std::sync::{atomic::Ordering, Arc};
use tokio::sync::{mpsc, oneshot, watch};
use wl_nl80211::{
    packet_core::{
        DecodeError, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_REQUEST,
    },
    packet_generic::GenlMessage,
    Nl80211Command, Nl80211Message,
};

pub fn registration_message(
    filter: &Filter,
) -> NetlinkMessage<GenlMessage<Nl80211Message>> {
    let mut message =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message {
            cmd: Nl80211Command::RegisterFrame,
            attributes: filter.attributes(),
        }));
    message.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    message
}

/// Only this operation consumes forwarded ACKs. An empty stream is failure,
/// not confirmation. A successful ACK means accepted, NEVER exclusive
/// ownership.
pub async fn registration_reply<S>(replies: S) -> Setup
where
    S: Stream<
        Item = Result<NetlinkMessage<GenlMessage<Nl80211Message>>, DecodeError>,
    >,
{
    futures::pin_mut!(replies);
    if let Some(reply) = replies.next().await {
        match reply {
            Err(error) => {
                return failure(format!(
                    "registration reply decoding failed: {error}"
                ))
            }
            Ok(message) => {
                if let NetlinkPayload::Error(error) = &message.payload {
                    let accepted = error.code.is_none();
                    let detail = if accepted {
                        "successful command ACK observed; registration ownership is NOT guaranteed".into()
                    } else {
                        format!("kernel rejected registration: {error:?}")
                    };
                    let raw = map_to_rawgenlmsg(message);
                    return match RawMessage::from_message(&raw, None, None) {
                        Ok(ack) => Setup {
                            accepted,
                            detail,
                            acknowledgement: Some(ack),
                        },
                        Err(error) => failure(format!(
                            "ACK evidence could not be retained: {error}"
                        )),
                    };
                }
                return failure(format!(
                    "unexpected registration reply before ACK: {:?}",
                    message.header
                ));
            }
        }
    }
    failure("registration reply stream ended WITHOUT successful ACK".into())
}

fn failure(detail: String) -> Setup {
    Setup {
        accepted: false,
        detail,
        acknowledgement: None,
    }
}

async fn read_identity(path: &str) -> IdentityRead {
    match tokio::time::timeout(
        output::IO_TIMEOUT,
        tokio::fs::read_to_string(path),
    )
    .await
    {
        Ok(Ok(value)) if !value.trim().is_empty() && value.len() <= 128 => {
            IdentityRead {
                value: Some(value.trim().into()),
                error: None,
            }
        }
        Ok(Ok(_)) => IdentityRead {
            value: None,
            error: Some("identity empty or oversized".into()),
        },
        Ok(Err(error)) => IdentityRead {
            value: None,
            error: Some(error.to_string()),
        },
        Err(error) => IdentityRead {
            value: None,
            error: Some(format!("identity read timeout: {error}")),
        },
    }
}

pub async fn run(
    args: Capture,
    filter: Filter,
    limits: Limits,
) -> anyhow::Result<()> {
    ensure!(args.delivery != Delivery::RegisteredRx || args.confirm_exclusive_test_interface,
        "registered RX requires explicit exclusive/disposable test interface confirmation");
    eprintln!("Privacy: raw frames, MACs, SSIDs, boot ID and other identities may be sensitive. No RF TX or clock changes. MLME is not all-radio capture; registered RX is not a noninterfering tap.");
    let mut writer = output::open(&args.output).await?;
    let boot_id = read_identity("/proc/sys/kernel/random/boot_id").await;
    let uuid = read_identity("/proc/sys/kernel/random/uuid").await;
    let time = host_now()?;
    let (id, method) = match uuid.value {
        Some(value) => (value, "kernel random UUID".into()),
        None => (
            format!("{}-{}", std::process::id(), time.0),
            format!(
                "pid+RAW-clock fallback; UUID unavailable: {:?}",
                uuid.error
            ),
        ),
    };
    let mut state = Running {
        session: Session {
            source: match args.delivery {
                Delivery::Mlme => Source::Nl80211Mlme,
                Delivery::RegisteredRx => Source::Nl80211RegisteredRx,
            },
            id,
            next_sequence: 0,
        },
        limits: limits.clone(),
        delivery: args.delivery,
        shared: Arc::new(Shared::default()),
        recorded: 0,
        matched: 0,
        early: 0,
    };
    output::write(&mut writer, &state.session.record(time, Event::Session {
        boot_id, session_id_method: method, filter: filter.clone(), limits: limits.clone(), delivery: args.delivery,
        exclusive_test_interface_asserted: args.confirm_exclusive_test_interface,
        wire_fidelity: "exact generic attribute payload; decoded headers (reserved genl bytes unavailable); malformed outer datagrams may be dropped by dependency; unmatched typed frames omitted, unclassifiable diagnostics retained".into(),
    })).await?;
    let (fault_tx, fault_rx) = watch::channel(None);
    let (events_tx, events_rx) = mpsc::channel(limits.queue_capacity as usize);
    let mut inputs = Inputs {
        events: events_rx,
        fault: fault_rx,
    };
    let connection = wl_nl80211::new_connection();
    let (mut connection, mut handle, mut unsolicited) = match connection {
        Ok(value) => value,
        Err(error) => {
            finish(
                &mut state,
                &mut writer,
                &mut inputs,
                &Stop::new("connection_unavailable", error.to_string()),
            )
            .await?;
            return Err(error.into());
        }
    };
    // Bind before multicast subscription. Only registered-RX opts into ACK
    // forwarding; shared library defaults and other connections are untouched.
    if let Err(error) = connection
        .socket_mut()
        .socket_mut()
        .bind(&SocketAddr::new(0, 0))
    {
        finish(
            &mut state,
            &mut writer,
            &mut inputs,
            &Stop::new("connection_setup_failed", error.to_string()),
        )
        .await?;
        return Err(error.into());
    }
    connection.set_forward_ack(args.delivery == Delivery::RegisteredRx);
    let (join_tx, join_rx) = oneshot::channel::<u32>();
    let (joined_tx, joined_rx) = oneshot::channel();
    let connection_fault = fault_tx.clone();
    let connection_task = tokio::spawn(async move {
        // Reuse async genetlink family resolution. Do NOT call the existing
        // blocking query_multicast_group_ids/new_multicast_connection helper.
        tokio::select! {
            _ = &mut connection => {
                report_fault(&connection_fault, Stop::new("transport_ended", "netlink connection ended during setup"));
                return;
            }
            group = join_rx => {
                if let Ok(group) = group {
                    let result = connection.socket_mut().socket_mut().add_membership(group);
                    let _ = joined_tx.send(result);
                }
            }
        }
        connection.await;
        report_fault(
            &connection_fault,
            Stop::new("transport_ended", "netlink connection ended"),
        );
    });
    let shared = state.shared.clone();
    let ingress_fault = fault_tx.clone();
    let ingress_filter = filter.clone();
    let ingress_task = tokio::spawn(async move {
        while let Some((message, address)) = unsolicited.next().await {
            shared.received.fetch_add(1, Ordering::Relaxed);
            let time = match host_now() {
                Ok(v) => v,
                Err(e) => {
                    report_fault(
                        &ingress_fault,
                        Stop::new("clock_read_error", e.to_string()),
                    );
                    return;
                }
            };
            let phase = shared.phase();
            let raw = match RawMessage::from_message(
                &message,
                Some(address.port_number()),
                Some(address.multicast_groups()),
            ) {
                Ok(value) => value,
                Err(error) => {
                    report_fault(&ingress_fault, Stop::new("message_too_large", format!("{error}; header={:?}; full message omitted by explicit size bound", message.header)));
                    return;
                }
            };
            let interpretation = interpret(&raw);
            let selection =
                ingress_filter.select(interpretation.frame.as_ref());
            if matches!(
                selection,
                Selection::DifferentInterface | Selection::DifferentFrame
            ) {
                shared.filtered.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if !enqueue(
                &events_tx,
                &ingress_fault,
                Ingress {
                    time,
                    observation: Observation {
                        phase,
                        raw,
                        interpretation,
                        selection,
                    },
                },
            ) {
                return;
            }
        }
        report_fault(
            &ingress_fault,
            Stop::new("transport_ended", "unsolicited stream ended"),
        );
    });
    let setup = async move {
        match args.delivery {
            Delivery::Mlme => {
                let family = match handle
                    .handle
                    .resolve_family::<Nl80211Message>()
                    .await
                {
                    Ok(v) => v,
                    Err(e) => return failure(e.to_string()),
                };
                let Some(group) = family.multicast_groups.get("mlme") else {
                    return failure("nl80211 MLME group unavailable".into());
                };
                if join_tx.send(*group).is_err() {
                    return failure(
                        "connection ended before membership request".into(),
                    );
                }
                match joined_rx.await {
                    Ok(Ok(())) => Setup { accepted: true, detail: format!("MLME membership added, group {group}; no RX registration, no complete-transmission guarantee"), acknowledgement: None },
                    Ok(Err(error)) => failure(error.to_string()), Err(error) => failure(error.to_string()),
                }
            }
            Delivery::RegisteredRx => {
                drop(join_tx);
                drop(joined_rx);
                match handle.request(registration_message(&filter)).await {
                    Ok(replies) => registration_reply(replies).await,
                    Err(error) => failure(error.to_string()),
                }
            }
        }
    };
    let result = supervise(
        &mut state,
        &mut writer,
        &mut inputs,
        setup,
        tokio::signal::ctrl_c(),
    )
    .await;
    // Abort and join OUR tasks before flushing the bounded tail. Closing this
    // socket removes its own registrations/memberships, not others' state.
    ingress_task.abort();
    connection_task.abort();
    let _ = ingress_task.await;
    let _ = connection_task.await;
    drop(fault_tx);
    let stop = result?;
    finish(&mut state, &mut writer, &mut inputs, &stop).await?;
    ensure!(
        matches!(stop.reason, "duration_limit" | "event_limit" | "cancelled"),
        "capture terminated: {}: {:?}",
        stop.reason,
        stop.detail
    );
    ensure!(
        stop.reason == "cancelled"
            || state.shared.phase.load(Ordering::Acquire) != 0,
        "capture ended before setup confirmation; see terminal record"
    );
    Ok(())
}
