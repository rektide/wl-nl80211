// SPDX-License-Identifier: MIT

#[path = "../../src/tests/fixtures/management.rs"]
pub mod bytes;

use super::{
    filter::{Filter, Interface},
    record::*,
};
use genetlink::message::RawGenlMessage;
use wl_nl80211::packet_core::NetlinkMessage;

pub fn filter() -> Filter {
    Filter {
        interface: Interface::Wdev(U64(0x0102_0304_0506_0708)),
        frame_type: 0xd0,
        body_prefix_hex: "0409".into(),
    }
}

pub fn raw(bytes: &[u8]) -> anyhow::Result<RawMessage> {
    RawMessage::from_message(
        &NetlinkMessage::<RawGenlMessage>::deserialize(bytes)?,
        Some(0),
        Some(0),
    )
}

pub fn records() -> anyhow::Result<Vec<Record>> {
    let filter = filter();
    let mut session = Session {
        source: Source::SyntheticKernelSourceFixture,
        id: "synthetic-management-v1".into(),
        next_sequence: 0,
    };
    let mut time = 9_007_199_254_740_993;
    let mut result = vec![session.record(U64(time), Event::Session {
        boot_id: IdentityRead { value: None, error: Some("synthetic fixture: host boot identity not read".into()) },
        session_id_method: "deterministic fixture label".into(), filter: filter.clone(),
        limits: Limits { duration_ms: 1000, registration_timeout_ms: 500, max_events: 5, queue_capacity: 64 },
        delivery: Delivery::RegisteredRx, exclusive_test_interface_asserted: false,
        wire_fidelity: "source-derived synthetic mixed RX/TX; not a live socket topology or valid FTM exchange".into(),
    })];
    for (index, bytes) in [
        bytes::RX_NETDEV,
        bytes::TX_NETDEV,
        bytes::RX_NON_NETDEV,
        bytes::TX_NON_NETDEV,
    ]
    .iter()
    .enumerate()
    {
        let raw = raw(bytes)?;
        let interpretation = interpret(&raw);
        let selection = filter.select(interpretation.frame.as_ref());
        time += 1;
        result.push(session.record(
            U64(time),
            Event::Observation(Box::new(Observation {
                phase: if index == 0 {
                    Phase::SetupPending
                } else {
                    Phase::CommandAccepted
                },
                raw,
                interpretation,
                selection,
            })),
        ));
        if index == 0 {
            time += 1;
            result.push(session.record(U64(time), Event::Setup { operation: "register_frame".into(), accepted: true,
                detail: Some("synthetic command acceptance; not ownership evidence".into()), acknowledgement: None }));
        }
    }
    let mut malformed = raw(bytes::RX_NETDEV)?;
    if let Payload::Generic { attributes_hex, .. } = &mut malformed.payload {
        *attributes_hex = "05003f0100000000".into();
        malformed.header.length = 28;
    }
    time += 1;
    let interpretation = interpret(&malformed);
    result.push(session.record(
        U64(time),
        Event::Observation(Box::new(Observation {
            phase: Phase::CommandAccepted,
            raw: malformed,
            interpretation,
            selection: super::filter::Selection::Indeterminate,
        })),
    ));
    time += 1;
    result.push(session.record(
        U64(time),
        Event::End {
            reason: "fixture_complete".into(),
            detail: None,
            received: U64(5),
            recorded: U64(5),
            matched: U64(4),
            early: U64(1),
            filtered: U64(0),
            discarded_backlog: U64(0),
        },
    ));
    Ok(result)
}
