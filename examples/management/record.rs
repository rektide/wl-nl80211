// SPDX-License-Identifier: MIT

use anyhow::{ensure, Context};
use genetlink::message::RawGenlMessage;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use wl_nl80211::{
    packet_core::{NetlinkHeader, NetlinkMessage, NetlinkPayload},
    packet_generic::GenlHeader,
    Nl80211Event, Nl80211Message,
};

use super::filter::{Filter, Selection};

pub const SCHEMA: &str = "wl-nl80211.management.v1";
pub const HOST_CLOCK: &str = "CLOCK_MONOTONIC_RAW";
pub const MAX_PAYLOAD: usize = 65_536;
pub const MAX_LINE: usize = 1_048_576;

/// JSON decimal strings, including every timestamp, cookie and WDEV. JSON
/// numbers are not accepted: a JS consumer may already have rounded them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U64(pub u64);

impl Serialize for U64 {
    fn serialize<S: Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}
impl<'de> Deserialize<'de> for U64 {
    fn deserialize<D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() || !text.bytes().all(|v| v.is_ascii_digit()) {
            return Err(serde::de::Error::custom(
                "expected decimal u64 string",
            ));
        }
        text.parse().map(Self).map_err(serde::de::Error::custom)
    }
}

#[cfg(any(feature = "tokio_socket", test))]
pub fn host_now() -> anyhow::Result<U64> {
    let time = rustix::time::clock_gettime(rustix::time::ClockId::MonotonicRaw);
    let seconds = u64::try_from(time.tv_sec)?;
    let nanoseconds = seconds
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(time.tv_nsec.try_into().ok()?))
        .context("CLOCK_MONOTONIC_RAW value exceeds u64 nanoseconds")?;
    Ok(U64(nanoseconds))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Nl80211Mlme,
    Nl80211RegisteredRx,
    SyntheticKernelSourceFixture,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    SetupPending,
    SubscriptionReady,
    CommandAccepted,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    Mlme,
    RegisteredRx,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub length: u32,
    pub message_type: u16,
    pub flags: u16,
    pub sequence_number: u32,
    pub port_number: u32,
}
impl From<&NetlinkHeader> for Header {
    fn from(v: &NetlinkHeader) -> Self {
        Self {
            length: v.length,
            message_type: v.message_type,
            flags: v.flags,
            sequence_number: v.sequence_number,
            port_number: v.port_number,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Payload {
    Generic {
        command: u8,
        version: u8,
        family_id: u16,
        attributes_hex: String,
    },
    Error {
        code: Option<i32>,
        remainder_hex: String,
    },
    Done {
        code: i32,
        extended_ack_hex: String,
    },
    Noop,
    Overrun {
        payload_hex: String,
    },
    Unmodeled {
        debug: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawMessage {
    pub header: Header,
    pub sender_port: Option<u32>,
    pub sender_groups: Option<u32>,
    pub payload: Payload,
}

impl RawMessage {
    pub fn from_message(
        message: &NetlinkMessage<RawGenlMessage>,
        sender_port: Option<u32>,
        sender_groups: Option<u32>,
    ) -> anyhow::Result<Self> {
        let payload = match &message.payload {
            NetlinkPayload::InnerMessage(raw) => {
                ensure!(
                    raw.payload.len() <= MAX_PAYLOAD,
                    "generic payload exceeds {MAX_PAYLOAD} bytes"
                );
                Payload::Generic {
                    command: raw.header.cmd,
                    version: raw.header.version,
                    family_id: raw.family_id,
                    attributes_hex: hex::encode(&raw.payload),
                }
            }
            NetlinkPayload::Error(error) => {
                ensure!(
                    error.header.len() <= MAX_PAYLOAD,
                    "error payload too large"
                );
                Payload::Error {
                    code: error.code.map(|v| v.get()),
                    remainder_hex: hex::encode(&error.header),
                }
            }
            NetlinkPayload::Done(done) => {
                ensure!(
                    done.extended_ack.len() <= MAX_PAYLOAD,
                    "done payload too large"
                );
                Payload::Done {
                    code: done.code,
                    extended_ack_hex: hex::encode(&done.extended_ack),
                }
            }
            NetlinkPayload::Noop => Payload::Noop,
            NetlinkPayload::Overrun(data) => {
                ensure!(data.len() <= MAX_PAYLOAD, "overrun payload too large");
                Payload::Overrun {
                    payload_hex: hex::encode(data),
                }
            }
            other => Payload::Unmodeled {
                debug: format!("{other:?}"),
            },
        };
        Ok(Self {
            header: (&message.header).into(),
            sender_port,
            sender_groups,
            payload,
        })
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        match &self.payload {
            Payload::Generic {
                attributes_hex: value,
                family_id,
                ..
            } => {
                ensure!(
                    *family_id == self.header.message_type,
                    "generic family/header mismatch"
                );
                decode_hex(value)?;
            }
            Payload::Error {
                remainder_hex: value,
                ..
            }
            | Payload::Done {
                extended_ack_hex: value,
                ..
            }
            | Payload::Overrun { payload_hex: value } => {
                decode_hex(value)?;
            }
            Payload::Unmodeled { debug } => {
                ensure!(debug.len() <= MAX_PAYLOAD, "diagnostic too large")
            }
            Payload::Noop => {}
        }
        Ok(())
    }
}

pub fn decode_hex(text: &str) -> anyhow::Result<Vec<u8>> {
    ensure!(
        text.len() <= 2 * MAX_PAYLOAD,
        "raw hex exceeds payload bound"
    );
    hex::decode(text).context("invalid raw hex")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    Rx,
    TxStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrameView {
    pub kind: FrameKind,
    pub if_index: Option<u32>,
    pub wdev: Option<U64>,
    pub cookie: Option<U64>,
    pub rx_device_ns: Option<U64>,
    pub tx_device_ns: Option<U64>,
    pub frequency_mhz: Option<u32>,
    pub frequency_offset_khz: Option<u32>,
    pub signal_dbm: Option<i32>,
    pub rx_mgmt_flags: Option<u32>,
    pub acknowledged: Option<bool>,
    pub frame_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interpretation {
    pub frame: Option<FrameView>,
    /// Diagnostic evidence, including typed decoding failure or an unmodeled
    /// command. Raw data remains independently present in the observation.
    pub diagnostic: Option<String>,
}

pub fn interpret(raw: &RawMessage) -> Interpretation {
    let frame = match &raw.payload {
        Payload::Generic {
            command,
            version,
            family_id,
            attributes_hex,
        } => {
            let payload = match decode_hex(attributes_hex) {
                Ok(v) => v,
                Err(error) => {
                    return diagnostic(format!("malformed raw hex: {error}"))
                }
            };
            let genl = RawGenlMessage::new(
                GenlHeader {
                    cmd: *command,
                    version: *version,
                },
                payload,
                *family_id,
            );
            if let Err(error) = genl.parse_into_genlmsg::<Nl80211Message>() {
                return diagnostic(format!(
                    "malformed nl80211 payload: {error}"
                ));
            }
            match Nl80211Event::parse(NetlinkMessage::from(genl)) {
                Some(Nl80211Event::FrameReceived(event)) => FrameView {
                    kind: FrameKind::Rx, if_index: event.if_index, wdev: event.wdev.map(U64), cookie: None,
                    rx_device_ns: event.rx_hw_timestamp.map(U64), tx_device_ns: event.tx_hw_timestamp.map(U64),
                    frequency_mhz: event.frequency_mhz, frequency_offset_khz: event.frequency_offset_khz,
                    signal_dbm: event.signal_dbm, rx_mgmt_flags: event.rx_mgmt_flags,
                    acknowledged: None, frame_hex: hex::encode(event.frame),
                },
                Some(Nl80211Event::FrameTxStatus(event)) => FrameView {
                    kind: FrameKind::TxStatus, if_index: event.if_index, wdev: event.wdev.map(U64), cookie: event.cookie.map(U64),
                    rx_device_ns: event.rx_hw_timestamp.map(U64), tx_device_ns: event.tx_hw_timestamp.map(U64),
                    frequency_mhz: None, frequency_offset_khz: None, signal_dbm: None, rx_mgmt_flags: None,
                    acknowledged: Some(event.acknowledged), frame_hex: hex::encode(event.frame),
                },
                _ => return diagnostic(format!("unmodeled nl80211 command {command} or missing frame attribute")),
            }
        }
        _ => {
            return diagnostic(
                "non-generic netlink notification; raw evidence retained"
                    .into(),
            )
        }
    };
    let warning = if hex::decode(&frame.frame_hex).is_ok_and(|v| v.len() < 24) {
        Some("truncated management frame header; raw frame retained".into())
    } else {
        None
    };
    Interpretation {
        frame: Some(frame),
        diagnostic: warning,
    }
}

fn diagnostic(text: String) -> Interpretation {
    Interpretation {
        frame: None,
        diagnostic: Some(text),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub phase: Phase,
    pub raw: RawMessage,
    pub interpretation: Interpretation,
    pub selection: Selection,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub duration_ms: u32,
    pub registration_timeout_ms: u32,
    pub max_events: u32,
    pub queue_capacity: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRead {
    pub value: Option<String>,
    pub error: Option<String>,
}

impl Limits {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (1..=3_600_000).contains(&self.duration_ms),
            "duration outside bounds"
        );
        ensure!(
            (1..=30_000).contains(&self.registration_timeout_ms),
            "setup timeout outside bounds"
        );
        ensure!(
            (1..=100_000).contains(&self.max_events),
            "event limit outside bounds"
        );
        ensure!(
            (1..=64).contains(&self.queue_capacity),
            "queue capacity outside bounds"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Session {
        boot_id: IdentityRead,
        session_id_method: String,
        filter: Filter,
        limits: Limits,
        delivery: Delivery,
        exclusive_test_interface_asserted: bool,
        wire_fidelity: String,
    },
    Setup {
        operation: String,
        accepted: bool,
        detail: Option<String>,
        acknowledgement: Option<RawMessage>,
    },
    Observation(Box<Observation>),
    End {
        reason: String,
        detail: Option<String>,
        received: U64,
        recorded: U64,
        matched: U64,
        early: U64,
        filtered: U64,
        discarded_backlog: U64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: String,
    pub source: Source,
    pub session_id: String,
    pub sequence: U64,
    pub host_clock: String,
    pub host_observation_ns: U64,
    pub event: Event,
}

pub struct Session {
    pub source: Source,
    pub id: String,
    pub next_sequence: u64,
}
impl Session {
    pub fn record(&mut self, time: U64, event: Event) -> Record {
        let result = Record {
            schema: SCHEMA.into(),
            source: self.source.clone(),
            session_id: self.id.clone(),
            sequence: U64(self.next_sequence),
            host_clock: HOST_CLOCK.into(),
            host_observation_ns: time,
            event,
        };
        self.next_sequence += 1;
        result
    }
}
