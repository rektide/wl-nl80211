// SPDX-License-Identifier: MIT

use super::{
    filter::{Filter, Selection},
    output,
    record::*,
};
use anyhow::{ensure, Context};
use serde::Serialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite};

#[derive(Default)]
pub struct Validator {
    pub identity: Option<(String, Source)>,
    pub filter: Option<Filter>,
    pub next_sequence: u64,
    pub recorded: u64,
    pub matched: u64,
    pub early: u64,
    pub setup_seen: bool,
    pub accepted: bool,
    pub ended: bool,
    pub max_events: u32,
}

impl Validator {
    pub fn accept(&mut self, record: &Record) -> anyhow::Result<()> {
        ensure!(!self.ended, "record after terminal record");
        ensure!(record.schema == SCHEMA, "unsupported recording schema");
        ensure!(
            record.host_clock == HOST_CLOCK,
            "unexpected host observation clock"
        );
        ensure!(
            !record.session_id.is_empty() && record.session_id.len() <= 128,
            "invalid session identity"
        );
        ensure!(
            record.sequence.0 == self.next_sequence,
            "missing/reordered record sequence"
        );
        if let Some(identity) = &self.identity {
            ensure!(
                identity == &(record.session_id.clone(), record.source.clone()),
                "mixed recording session/source"
            );
        }
        match &record.event {
            Event::Session {
                filter,
                limits,
                delivery,
                exclusive_test_interface_asserted,
                ..
            } => {
                ensure!(
                    self.identity.is_none() && record.sequence.0 == 0,
                    "duplicate/noninitial session record"
                );
                filter.validate()?;
                limits.validate()?;
                if record.source == Source::Nl80211RegisteredRx {
                    ensure!(*delivery == Delivery::RegisteredRx && *exclusive_test_interface_asserted, "registered RX needs explicit exclusive-test-interface assertion");
                }
                if record.source == Source::Nl80211Mlme {
                    ensure!(
                        *delivery == Delivery::Mlme,
                        "MLME source/delivery mismatch"
                    );
                }
                self.identity =
                    Some((record.session_id.clone(), record.source.clone()));
                self.filter = Some(filter.clone());
                self.max_events = limits.max_events;
            }
            Event::Setup {
                accepted,
                acknowledgement,
                ..
            } => {
                ensure!(
                    self.identity.is_some() && !self.setup_seen,
                    "setup outside session or duplicate setup"
                );
                if let Some(raw) = acknowledgement {
                    raw.validate()?;
                }
                self.setup_seen = true;
                self.accepted = *accepted;
            }
            Event::Observation(observation) => {
                ensure!(self.identity.is_some(), "observation before session");
                if observation.phase != Phase::SetupPending {
                    ensure!(
                        self.accepted,
                        "ready observation before accepted setup"
                    );
                }
                observation.raw.validate()?;
                if let Some(frame) = &observation.interpretation.frame {
                    decode_hex(&frame.frame_hex)?;
                }
                self.recorded += 1;
                self.matched +=
                    u64::from(observation.selection == Selection::Match);
                self.early +=
                    u64::from(observation.phase == Phase::SetupPending);
                ensure!(
                    self.recorded <= u64::from(self.max_events),
                    "recording exceeded event limit"
                );
            }
            Event::End {
                received,
                recorded,
                matched,
                early,
                filtered,
                discarded_backlog,
                ..
            } => {
                ensure!(self.identity.is_some(), "end before session");
                ensure!(
                    recorded.0 == self.recorded
                        && matched.0 == self.matched
                        && early.0 == self.early,
                    "terminal counters disagree with records"
                );
                ensure!(
                    u128::from(received.0)
                        >= u128::from(recorded.0)
                            + u128::from(filtered.0)
                            + u128::from(discarded_backlog.0),
                    "invalid terminal receipt/discard counts"
                );
                self.ended = true;
            }
        }
        self.next_sequence += 1;
        Ok(())
    }
    pub fn finish(&self) -> anyhow::Result<()> {
        ensure!(
            self.identity.is_some() && self.ended,
            "incomplete recording: missing session or terminal record"
        );
        Ok(())
    }
}

#[derive(Serialize)]
struct ReplayRecord<'a> {
    schema: &'static str,
    source: &'static str,
    original: &'a Record,
    redecoded: Option<Interpretation>,
    selection: Option<Selection>,
}

pub async fn run<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    writer: &mut W,
) -> anyhow::Result<()> {
    let mut state = Validator::default();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = tokio::time::timeout(
            output::IO_TIMEOUT,
            (&mut reader)
                .take((MAX_LINE + 1) as u64)
                .read_until(b'\n', &mut line),
        )
        .await
        .context("replay input read timeout")??;
        if n == 0 {
            break;
        }
        ensure!(n <= MAX_LINE, "JSONL record exceeds bound");
        ensure!(
            line.last() == Some(&b'\n'),
            "truncated JSONL line: missing newline"
        );
        let record: Record =
            serde_json::from_slice(&line).with_context(|| {
                format!("malformed JSONL record {}", state.next_sequence)
            })?;
        state.accept(&record)?;
        let redecoded = if let Event::Observation(v) = &record.event {
            Some(interpret(&v.raw))
        } else {
            None
        };
        let selection = redecoded.as_ref().map(|v| {
            state
                .filter
                .as_ref()
                .expect("validated session")
                .select(v.frame.as_ref())
        });
        output::write(
            writer,
            &ReplayRecord {
                schema: "wl-nl80211.management-replay.v1",
                source: "offline_redecode",
                original: &record,
                redecoded,
                selection,
            },
        )
        .await?;
    }
    state.finish()
}
