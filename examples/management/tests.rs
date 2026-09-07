// SPDX-License-Identifier: MIT

use super::{filter::Selection, lifecycle::*, record::*, *};
use clap::Parser;
use std::{future::pending, sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch};
use wl_nl80211::packet_core::Emitable;

#[test]
fn cli_requires_explicit_identity_filter_and_safe_rx_confirmation() {
    assert_eq!(
        clap::error::ErrorKind::DisplayHelp,
        Cli::try_parse_from(["management", "--help"])
            .unwrap_err()
            .kind()
    );
    assert!(Cli::try_parse_from(["management", "capture"]).is_err());
    assert!(
        Cli::try_parse_from(["management", "capture", "--if-index", "7"])
            .is_err()
    );
    assert!(Cli::try_parse_from([
        "management",
        "capture",
        "--if-index",
        "7",
        "--preset",
        "ftm-response"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "management",
        "capture",
        "--if-index",
        "7",
        "--preset",
        "ftm-response",
        "--delivery",
        "registered-rx"
    ])
    .is_err());
    assert!(Cli::try_parse_from([
        "management",
        "capture",
        "--if-index",
        "7",
        "--preset",
        "ftm-response",
        "--delivery",
        "registered-rx",
        "--confirm-exclusive-test-interface"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "management",
        "capture",
        "--if-index",
        "7",
        "--wdev",
        "9",
        "--preset",
        "ftm-response"
    ])
    .is_err());
    assert!(Cli::try_parse_from([
        "management",
        "capture",
        "--if-index",
        "7",
        "--match-hex",
        "0421"
    ])
    .is_err());
    let Command::Capture(args) = Cli::try_parse_from([
        "management",
        "capture",
        "--wdev",
        "0xffffffffffffffff",
        "--frame-type",
        "0x00d0",
        "--match-hex",
        "",
    ])
    .unwrap()
    .command
    else {
        panic!()
    };
    assert!(args.filter().is_err());
}

#[test]
fn source_derived_preset_registration_wire_prefixes() {
    for (preset, prefix) in [
        (Preset::FtmRequest, [4, 32]),
        (Preset::FtmResponse, [4, 33]),
        (Preset::TmResponse, [11, 1]),
    ] {
        let filter = Filter {
            interface: Interface::IfIndex(7),
            frame_type: 0xd0,
            body_prefix_hex: hex::encode(preset.prefix()),
        };
        filter.validate().unwrap();
        let attrs = filter.attributes();
        let mut wire = vec![0xff; attrs.as_slice().buffer_len()];
        attrs.as_slice().emit(&mut wire);
        // nl80211.h: IFINDEX=3, FRAME_MATCH=91, FRAME_TYPE=101. Independent
        // numeric NLA layout, not an expectation from our builder constants.
        assert_eq!(
            vec![
                8, 0, 3, 0, 7, 0, 0, 0, 6, 0, 91, 0, prefix[0], prefix[1], 0,
                0, 6, 0, 101, 0, 0xd0, 0, 0, 0
            ],
            wire
        );
        #[cfg(feature = "tokio_socket")]
        {
            let message = live::registration_message(&filter);
            assert_eq!(5, message.header.flags);
            let wl_nl80211::packet_core::NetlinkPayload::InnerMessage(message) =
                message.payload
            else {
                panic!()
            };
            assert_eq!(58, message.header.cmd);
        }
    }
}

#[test]
fn raw_frame_optional_metadata_and_json_u64_strings() {
    let rx =
        record::interpret(&fixture::raw(fixture::bytes::RX_NETDEV).unwrap())
            .frame
            .unwrap();
    assert_eq!(Some(U64(0x4142_4344_4546_4748)), rx.rx_device_ns);
    assert_eq!(Some(U64(0x5152_5354_5556_5758)), rx.tx_device_ns);
    assert_eq!(None, rx.cookie);
    let tx = record::interpret(
        &fixture::raw(fixture::bytes::TX_NON_NETDEV).unwrap(),
    )
    .frame
    .unwrap();
    assert_eq!(None, tx.if_index);
    assert_eq!(None, tx.rx_device_ns);
    assert_eq!(None, tx.tx_device_ns);
    assert_eq!(Some(false), tx.acknowledged);
    assert_eq!(Some(U64(0x2122_2324_2526_2728)), tx.cookie);
    for value in [0, 9_007_199_254_740_993, u64::MAX] {
        let json = serde_json::to_string(&U64(value)).unwrap();
        assert_eq!(format!("\"{value}\""), json);
        assert_eq!(U64(value), serde_json::from_str(&json).unwrap());
    }
    assert!(serde_json::from_str::<U64>("9007199254740993").is_err());
    assert!(serde_json::from_str::<U64>("\"18446744073709551616\"").is_err());
    assert!(serde_json::from_str::<U64>("\"-1\"").is_err());
}

#[test]
fn filter_header_offset_identity_and_malformed_evidence() {
    let filter = fixture::filter();
    let mut frame =
        interpret(&fixture::raw(fixture::bytes::RX_NETDEV).unwrap())
            .frame
            .unwrap();
    assert_eq!(Selection::Match, filter.select(Some(&frame)));
    let complete_frame = frame.frame_hex.clone();
    frame.frame_hex = hex::encode(&hex::decode(&complete_frame).unwrap()[..25]);
    assert_eq!(Selection::Indeterminate, filter.select(Some(&frame)));
    frame.frame_hex = complete_frame;
    let mut bytes = hex::decode(&frame.frame_hex).unwrap();
    bytes[1] |= 0x80;
    bytes.splice(24..24, [1, 2, 3, 4]);
    frame.frame_hex = hex::encode(bytes);
    assert_eq!(Selection::Match, filter.select(Some(&frame)));
    frame.wdev = Some(U64(9));
    assert_eq!(Selection::DifferentInterface, filter.select(Some(&frame)));
    frame.wdev = None;
    assert_eq!(Selection::Indeterminate, filter.select(Some(&frame)));
    let mut raw = fixture::raw(fixture::bytes::RX_NETDEV).unwrap();
    if let Payload::Generic { attributes_hex, .. } = &mut raw.payload {
        *attributes_hex = "03000100".into();
    }
    let view = interpret(&raw);
    assert!(view.frame.is_none());
    assert!(view.diagnostic.unwrap().contains("malformed"));
    assert!(serde_json::to_string(&raw).unwrap().contains("03000100"));
}

#[tokio::test]
async fn fixture_replay_roundtrips_raw_and_rejects_truncation_and_schema_errors(
) {
    let records = fixture::records().unwrap();
    let mut input = Vec::new();
    for record in &records {
        output::write(&mut input, record).await.unwrap();
    }
    let mut replayed = Vec::new();
    replay::run(input.as_slice(), &mut replayed).await.unwrap();
    for (line, record) in replayed
        .split(|b| *b == b'\n')
        .filter(|v| !v.is_empty())
        .zip(&records)
    {
        let value: serde_json::Value = serde_json::from_slice(line).unwrap();
        assert_eq!(
            *record,
            serde_json::from_value(value["original"].clone()).unwrap()
        );
    }
    assert!(replay::run(&input[..input.len() - 1], &mut Vec::new())
        .await
        .is_err());
    assert!(replay::run(b"{broken}\n".as_slice(), &mut Vec::new())
        .await
        .is_err());
    let mut validator = replay::Validator::default();
    validator.accept(&records[0]).unwrap();
    assert!(validator.finish().is_err());
    let mut wrong = records[1].clone();
    wrong.schema = "future.v99".into();
    assert!(validator.accept(&wrong).is_err());
    wrong = records[1].clone();
    wrong.sequence = U64(99);
    assert!(validator.accept(&wrong).is_err());
}

#[tokio::test(start_paused = true)]
async fn output_and_replay_reads_have_timeouts_and_size_bounds() {
    let (_peer, mut stalled) = tokio::io::duplex(1);
    assert!(output::write(&mut stalled, &fixture::records().unwrap()[0])
        .await
        .unwrap_err()
        .to_string()
        .contains("timeout"));
    let (_peer, reader) = tokio::io::duplex(1);
    assert!(
        replay::run(tokio::io::BufReader::new(reader), &mut Vec::new())
            .await
            .is_err()
    );
    let oversized = vec![b'x'; MAX_LINE + 1];
    assert!(replay::run(oversized.as_slice(), &mut Vec::new())
        .await
        .unwrap_err()
        .to_string()
        .contains("bound"));
}

#[tokio::test]
async fn recording_files_are_private_and_never_overwritten() {
    use std::os::unix::fs::PermissionsExt;
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".test-agent/management");
    tokio::fs::create_dir_all(&directory).await.unwrap();
    let path = directory.join(format!(
        "create-new-{}-{}.jsonl",
        std::process::id(),
        host_now().unwrap().0
    ));
    let mut writer = output::open(path.to_str().unwrap()).await.unwrap();
    output::write(&mut writer, &fixture::records().unwrap()[0])
        .await
        .unwrap();
    output::flush(&mut writer).await.unwrap();
    drop(writer);
    let before = tokio::fs::read(&path).await.unwrap();
    assert!(output::open(path.to_str().unwrap()).await.is_err());
    assert_eq!(before, tokio::fs::read(&path).await.unwrap());
    assert_eq!(
        0o600,
        tokio::fs::metadata(&path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    );
    tokio::fs::remove_file(path).await.unwrap();
}

async fn running() -> (
    Running,
    Vec<u8>,
    Inputs,
    mpsc::Sender<Ingress>,
    watch::Sender<Option<Stop>>,
) {
    let mut writer = Vec::new();
    let records = fixture::records().unwrap();
    output::write(&mut writer, &records[0]).await.unwrap();
    let state = Running {
        session: Session {
            source: Source::SyntheticKernelSourceFixture,
            id: records[0].session_id.clone(),
            next_sequence: 1,
        },
        limits: Limits {
            duration_ms: 100,
            registration_timeout_ms: 30,
            max_events: 5,
            queue_capacity: 2,
        },
        delivery: Delivery::RegisteredRx,
        shared: Arc::new(Shared::default()),
        recorded: 0,
        matched: 0,
        early: 0,
    };
    let (tx, rx) = mpsc::channel(2);
    let (fault_tx, fault_rx) = watch::channel(None);
    (
        state,
        writer,
        Inputs {
            events: rx,
            fault: fault_rx,
        },
        tx,
        fault_tx,
    )
}
fn early() -> Ingress {
    let record = fixture::records().unwrap().remove(1);
    let Event::Observation(observation) = record.event else {
        panic!()
    };
    Ingress {
        time: record.host_observation_ns,
        observation: *observation,
    }
}
fn accepted() -> Setup {
    Setup {
        accepted: true,
        detail: "scripted command ACK; no ownership claim".into(),
        acknowledgement: None,
    }
}

#[tokio::test(start_paused = true)]
async fn early_events_are_recorded_before_setup_and_zero_frames_is_distinct() {
    use std::sync::atomic::Ordering;
    let (mut state, mut writer, mut inputs, tx, _fault) = running().await;
    state.shared.received.store(1, Ordering::Relaxed);
    tx.send(early()).await.unwrap();
    let setup = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        accepted()
    };
    let stop =
        supervise(&mut state, &mut writer, &mut inputs, setup, pending())
            .await
            .unwrap();
    assert_eq!("duration_limit", stop.reason);
    assert_eq!(Phase::CommandAccepted, state.shared.phase());
    assert_eq!(1, state.early);
    assert_eq!(1, state.recorded);
    finish(&mut state, &mut writer, &mut inputs, &stop)
        .await
        .unwrap();
    replay::run(writer.as_slice(), &mut Vec::new())
        .await
        .unwrap();
    let (mut state, mut writer, mut inputs, _tx, _fault) = running().await;
    let stop = supervise(
        &mut state,
        &mut writer,
        &mut inputs,
        async { accepted() },
        pending(),
    )
    .await
    .unwrap();
    assert_eq!("duration_limit", stop.reason);
    assert_eq!(0, state.recorded);
    finish(&mut state, &mut writer, &mut inputs, &stop)
        .await
        .unwrap();
    replay::run(writer.as_slice(), &mut Vec::new())
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn setup_timeout_transport_end_cancel_and_limits_are_explicit() {
    let (mut state, mut writer, mut inputs, _tx, _fault) = running().await;
    assert_eq!(
        "setup_timeout",
        supervise(&mut state, &mut writer, &mut inputs, pending(), pending())
            .await
            .unwrap()
            .reason
    );
    let (mut state, mut writer, mut inputs, tx, _fault) = running().await;
    drop(tx);
    assert_eq!(
        "transport_ended",
        supervise(&mut state, &mut writer, &mut inputs, pending(), pending())
            .await
            .unwrap()
            .reason
    );
    let (mut state, mut writer, mut inputs, _tx, _fault) = running().await;
    assert_eq!(
        "cancelled",
        supervise(&mut state, &mut writer, &mut inputs, pending(), async {
            Ok(())
        })
        .await
        .unwrap()
        .reason
    );
    let (mut state, mut writer, mut inputs, tx, _fault) = running().await;
    state.limits.max_events = 1;
    tx.send(early()).await.unwrap();
    tx.send(early()).await.unwrap();
    assert_eq!(
        "event_limit",
        supervise(&mut state, &mut writer, &mut inputs, pending(), pending())
            .await
            .unwrap()
            .reason
    );
    assert_eq!(1, state.recorded);
    assert_eq!(1, inputs.events.len());
}

#[tokio::test(start_paused = true)]
async fn overload_stops_and_preserves_bounded_early_tail() {
    let (mut state, mut writer, mut inputs, tx, fault) = running().await;
    state
        .shared
        .received
        .store(3, std::sync::atomic::Ordering::Relaxed);
    assert!(enqueue(&tx, &fault, early()));
    assert!(enqueue(&tx, &fault, early()));
    assert!(!enqueue(&tx, &fault, early()));
    // A secondary connection closure must not overwrite the primary overload.
    report_fault(&fault, Stop::new("transport_ended", "secondary closure"));
    let stop =
        supervise(&mut state, &mut writer, &mut inputs, pending(), pending())
            .await
            .unwrap();
    assert_eq!("queue_overflow", stop.reason);
    finish(&mut state, &mut writer, &mut inputs, &stop)
        .await
        .unwrap();
    assert_eq!(2, state.recorded);
    replay::run(writer.as_slice(), &mut Vec::new())
        .await
        .unwrap();
}

#[cfg(feature = "tokio_socket")]
#[tokio::test]
async fn registration_requires_actual_ack_and_keeps_kernel_error_evidence() {
    use wl_nl80211::{
        packet_core::{ErrorMessage, NetlinkMessage, NetlinkPayload},
        packet_generic::GenlMessage,
        Nl80211Message,
    };
    type Reply = NetlinkMessage<GenlMessage<Nl80211Message>>;
    let result = live::registration_reply(futures::stream::empty()).await;
    assert!(!result.accepted);
    assert!(result.detail.contains("WITHOUT successful ACK"));
    for code in [None, std::num::NonZeroI32::new(-114)] {
        let mut error = ErrorMessage::default();
        error.code = code;
        error.header = vec![1, 2, 3, 4];
        let message: Reply = NetlinkMessage::new(
            Default::default(),
            NetlinkPayload::Error(error),
        );
        let result =
            live::registration_reply(futures::stream::iter([Ok(message)]))
                .await;
        assert_eq!(code.is_none(), result.accepted);
        let Payload::Error { remainder_hex, .. } =
            result.acknowledgement.unwrap().payload
        else {
            panic!()
        };
        assert_eq!("01020304", remainder_hex);
    }
}
