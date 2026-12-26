// SPDX-License-Identifier: MIT

use genetlink::RawGenlMessage;
use netlink_packet_core::{
    DefaultNla, Emitable, NetlinkMessage, Nla, NlaBuffer, Parseable,
};
use netlink_packet_generic::GenlMessage;

use super::assert_event_fixture;
use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Event, Nl80211Frame,
    Nl80211FrameWaitCancel, Nl80211InterfaceId, Nl80211Message,
    Nl80211RegisterFrame,
};

fn parse_event(raw: &[u8]) -> Nl80211Event {
    let message = NetlinkMessage::<RawGenlMessage>::deserialize(raw)
        .expect("deserialize exact fixture");
    Nl80211Event::parse_detailed(message).expect("parse exact fixture")
}

#[test]
fn interface_id_accessors_and_builder_replacement_are_unambiguous() {
    let if_index = Nl80211InterfaceId::from(7u32);
    assert_eq!(Some(7), if_index.if_index());
    assert_eq!(None, if_index.wdev());
    assert_eq!(Nl80211Attr::IfIndex(7), Nl80211Attr::from(if_index));

    let wdev = Nl80211InterfaceId::Wdev(0x0102_0304_0506_0708);
    assert_eq!(None, wdev.if_index());
    assert_eq!(Some(0x0102_0304_0506_0708), wdev.wdev());
    assert_eq!(
        vec![Nl80211Attr::Wdev(9)],
        Nl80211Frame::new(7)
            .interface_id(Nl80211InterfaceId::Wdev(9))
            .build()
    );
    assert_eq!(
        vec![Nl80211Attr::IfIndex(8)],
        Nl80211Frame::new_wdev(9)
            .interface_id(Nl80211InterfaceId::IfIndex(8))
            .build()
    );
}

fn emitted_generic_payload(message: Nl80211Message) -> Vec<u8> {
    let raw = GenlMessage::new(
        netlink_packet_generic::GenlHeader {
            cmd: message.cmd.into(),
            version: 1,
        },
        message,
        0x32,
    );
    let mut bytes = Vec::new();
    raw.emit(&mut bytes).unwrap();
    bytes
}

fn assert_invalid_target(
    result: Result<Nl80211Message, Nl80211Error>,
    if_index_count: usize,
    wdev_count: usize,
) {
    let error = result.unwrap_err();
    assert_eq!(crate::ErrorKind::InvalidInput, error.kind());
    assert!(error.to_string().contains(&format!(
        "IFINDEX count: {if_index_count}, WDEV count: {wdev_count}"
    )));
}

#[test]
fn every_management_request_rejects_both_or_neither_target() {
    let both = || vec![Nl80211Attr::IfIndex(7), Nl80211Attr::Wdev(8)];
    assert_invalid_target(Nl80211Frame::message(Vec::new()), 0, 0);
    assert_invalid_target(Nl80211RegisterFrame::message(Vec::new()), 0, 0);
    assert_invalid_target(Nl80211FrameWaitCancel::message(Vec::new()), 0, 0);
    assert_invalid_target(Nl80211Frame::message(both()), 1, 1);
    assert_invalid_target(Nl80211RegisterFrame::message(both()), 1, 1);
    assert_invalid_target(Nl80211FrameWaitCancel::message(both()), 1, 1);
    assert_invalid_target(
        Nl80211Frame::message(vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::IfIndex(8),
        ]),
        2,
        0,
    );
}

#[test]
fn complete_outbound_management_request_wire_fixtures() {
    let frame_ifindex = Nl80211Frame::message(
        Nl80211Frame::new(7)
            .frame(vec![0xd0, 0])
            .duration(40)
            .dont_wait_for_ack(true)
            .build(),
    )
    .expect("one IFINDEX");
    assert_eq!(Nl80211Command::Frame, frame_ifindex.cmd);
    assert_eq!(
        vec![
            59, 1, 0, 0, 8, 0, 3, 0, 7, 0, 0, 0, 6, 0, 51, 0, 0xd0, 0, 0, 0, 8,
            0, 87, 0, 40, 0, 0, 0, 4, 0, 142, 0,
        ],
        emitted_generic_payload(frame_ifindex)
    );

    let frame_wdev = Nl80211Frame::message(
        Nl80211Frame::new_wdev(0x0102_0304_0506_0708)
            .frame(vec![0xd0, 0])
            .duration(40)
            .dont_wait_for_ack(true)
            .build(),
    )
    .expect("one WDEV");
    assert_eq!(
        vec![
            59, 1, 0, 0, 6, 0, 51, 0, 0xd0, 0, 0, 0, 8, 0, 87, 0, 40, 0, 0, 0,
            4, 0, 142, 0, 12, 0, 153, 0, 8, 7, 6, 5, 4, 3, 2, 1,
        ],
        emitted_generic_payload(frame_wdev)
    );

    let register_ifindex = Nl80211RegisterFrame::message(
        Nl80211RegisterFrame::new(7)
            .frame_match(vec![4, 9])
            .frame_type(0x00d0)
            .receive_multicast(true)
            .build(),
    )
    .expect("one IFINDEX");
    assert_eq!(Nl80211Command::RegisterFrame, register_ifindex.cmd);
    assert_eq!(
        vec![
            58, 1, 0, 0, 8, 0, 3, 0, 7, 0, 0, 0, 6, 0, 91, 0, 4, 9, 0, 0, 6, 0,
            101, 0, 0xd0, 0, 0, 0, 4, 0, 0x21, 1,
        ],
        emitted_generic_payload(register_ifindex)
    );

    let register_wdev = Nl80211RegisterFrame::message(
        Nl80211RegisterFrame::new_wdev(0x0102_0304_0506_0708)
            .frame_match(vec![4, 9])
            .frame_type(0x00d0)
            .receive_multicast(true)
            .build(),
    )
    .expect("one WDEV");
    assert_eq!(
        vec![
            58, 1, 0, 0, 6, 0, 91, 0, 4, 9, 0, 0, 6, 0, 101, 0, 0xd0, 0, 0, 0,
            12, 0, 153, 0, 8, 7, 6, 5, 4, 3, 2, 1, 4, 0, 0x21, 1,
        ],
        emitted_generic_payload(register_wdev)
    );

    let cancel_ifindex = Nl80211FrameWaitCancel::message(
        Nl80211FrameWaitCancel::new(7, 0x0102_0304_0506_0708).build(),
    )
    .expect("one IFINDEX");
    assert_eq!(Nl80211Command::FrameWaitCancel, cancel_ifindex.cmd);
    assert_eq!(
        vec![
            67, 1, 0, 0, 8, 0, 3, 0, 7, 0, 0, 0, 12, 0, 88, 0, 8, 7, 6, 5, 4,
            3, 2, 1,
        ],
        emitted_generic_payload(cancel_ifindex)
    );

    let cancel_wdev = Nl80211FrameWaitCancel::message(
        Nl80211FrameWaitCancel::new_wdev(
            0x1112_1314_1516_1718,
            0x0102_0304_0506_0708,
        )
        .build(),
    )
    .expect("one WDEV");
    assert_eq!(
        vec![
            67, 1, 0, 0, 12, 0, 88, 0, 8, 7, 6, 5, 4, 3, 2, 1, 12, 0, 153, 0,
            0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
        ],
        emitted_generic_payload(cancel_wdev)
    );
}

#[test]
fn management_builders_emit_exact_target_and_options() {
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::Frame(vec![0xd0, 0x00]),
            Nl80211Attr::Duration(40),
            Nl80211Attr::DontWaitForAck,
        ],
        Nl80211Frame::new(7)
            .frame(vec![0xd0, 0x00])
            .duration(40)
            .dont_wait_for_ack(true)
            .build()
    );
    assert_eq!(
        vec![
            Nl80211Attr::FrameMatch(vec![0x04, 0x09]),
            Nl80211Attr::FrameType(0x00d0.into()),
            Nl80211Attr::Wdev(11),
            Nl80211Attr::ReceiveMulticast,
        ],
        Nl80211RegisterFrame::new_wdev(11)
            .frame_type(0x00d0)
            .frame_match(vec![0x04, 0x09])
            .receive_multicast(true)
            .build()
    );
    assert_eq!(
        vec![Nl80211Attr::Cookie(13), Nl80211Attr::Wdev(12)],
        Nl80211FrameWaitCancel::new_wdev(12, 13).build()
    );
}

#[test]
fn frame_attributes_parse_independent_wire_fixtures() {
    for (raw, expected) in [
        (&[8, 0, 87, 0, 40, 0, 0, 0][..], Nl80211Attr::Duration(40)),
        (&[4, 0, 142, 0][..], Nl80211Attr::DontWaitForAck),
        (
            &[8, 0, 151, 0, 0xd1, 0xff, 0xff, 0xff][..],
            Nl80211Attr::RxSignalDbm(-47),
        ),
        (&[8, 0, 188, 0, 3, 0, 0, 0][..], Nl80211Attr::RxMgmtFlags(3)),
        (&[4, 0, 0x21, 0x01][..], Nl80211Attr::ReceiveMulticast),
        (
            &[12, 0, 0x3f, 0x01, 8, 7, 6, 5, 4, 3, 2, 1][..],
            Nl80211Attr::TxHwTimestamp(0x0102_0304_0506_0708),
        ),
        (
            &[
                12, 0, 0x40, 0x01, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12,
                0x11,
            ][..],
            Nl80211Attr::RxHwTimestamp(0x1112_1314_1516_1718),
        ),
    ] {
        let parsed = Nl80211Attr::parse(
            &NlaBuffer::new(raw).expect("valid exact attribute fixture"),
        )
        .expect("parse attribute fixture");
        assert_eq!(expected, parsed);
        let mut emitted = Vec::new();
        expected.emit(&mut emitted).unwrap();
        assert_eq!(raw, emitted);
    }
}

#[test]
fn rx_event_retains_all_metadata_unknown_attr_and_raw_frame() {
    // Hand-constructed from nl80211_send_mgmt()'s ABI shape. Attribute 400 is
    // deliberately unknown to this crate and the one-byte frame is malformed.
    let raw = [
        0x70, 0, 0, 0, 0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x3b, 1, 0, 0, 8,
        0, 3, 0, 0x44, 0x33, 0x22, 0x11, 12, 0, 0x99, 0, 8, 7, 6, 5, 4, 3, 2,
        1, 8, 0, 38, 0, 0x64, 0x14, 0, 0, 8, 0, 0x22, 1, 0xfa, 0, 0, 0, 8, 0,
        151, 0, 0xd1, 0xff, 0xff, 0xff, 8, 0, 188, 0, 3, 0, 0, 0, 12, 0, 0x3f,
        1, 8, 7, 6, 5, 4, 3, 2, 1, 12, 0, 0x40, 1, 0x18, 0x17, 0x16, 0x15,
        0x14, 0x13, 0x12, 0x11, 5, 0, 51, 0, 0xd0, 0, 0, 0, 8, 0, 0x90, 1,
        0xde, 0xad, 0xbe, 0xef,
    ];
    let Nl80211Event::FrameReceived(event) = parse_event(&raw) else {
        panic!("expected RX frame event")
    };
    assert_eq!(Some(0x1122_3344), event.if_index);
    assert_eq!(Some(0x0102_0304_0506_0708), event.wdev);
    assert_eq!(Some(5220), event.frequency_mhz);
    assert_eq!(Some(250), event.frequency_offset_khz);
    assert_eq!(Some(-47), event.signal_dbm);
    assert_eq!(Some(3), event.rx_mgmt_flags);
    assert_eq!(Some(0x0102_0304_0506_0708), event.tx_hw_timestamp);
    assert_eq!(Some(0x1112_1314_1516_1718), event.rx_hw_timestamp);
    assert_eq!(vec![0xd0], event.frame);
    assert!(event.parsed_frame().is_err());
    assert_eq!(
        Some(&Nl80211Attr::Other(DefaultNla::new(
            400,
            vec![0xde, 0xad, 0xbe, 0xef]
        ))),
        event.attributes.last()
    );
}

#[test]
fn tx_status_retains_wdev_cookie_ack_timestamps_raw_attrs_and_frame() {
    let raw = [
        0x58, 0, 0, 0, 0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x3c, 1, 0, 0,
        12, 0, 0x99, 0, 8, 7, 6, 5, 4, 3, 2, 1, 6, 0, 51, 0, 0xd0, 0, 0, 0, 12,
        0, 88, 0, 0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21, 4, 0, 92, 0,
        12, 0, 0x3f, 1, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 12, 0,
        0x40, 1, 0x48, 0x47, 0x46, 0x45, 0x44, 0x43, 0x42, 0x41, 8, 0, 0x90, 1,
        9, 8, 7, 6,
    ];
    let Nl80211Event::FrameTxStatus(event) = parse_event(&raw) else {
        panic!("expected TX-status event")
    };
    assert_eq!(None, event.if_index);
    assert_eq!(Some(0x0102_0304_0506_0708), event.wdev);
    assert_eq!(Some(0x2122_2324_2526_2728), event.cookie);
    assert!(event.acknowledged);
    assert_eq!(Some(0x3132_3334_3536_3738), event.tx_hw_timestamp);
    assert_eq!(Some(0x4142_4344_4546_4748), event.rx_hw_timestamp);
    assert_eq!(vec![0xd0, 0], event.frame);
    assert_eq!(7, event.attributes.len());
    assert_eq!(
        Some(&Nl80211Attr::Other(DefaultNla::new(400, vec![9, 8, 7, 6]))),
        event.attributes.last()
    );
}

#[test]
fn unknown_message_preserves_command_and_all_attributes() {
    let raw = [
        0x24, 0, 0, 0, 0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 200, 1, 0, 0, 8,
        0, 1, 0, 0x78, 0x56, 0x34, 0x12, 8, 0, 0x90, 1, 1, 2, 3, 4,
    ];
    let Nl80211Event::Unknown(message) = parse_event(&raw) else {
        panic!("expected unmodelled event")
    };
    assert_eq!(Nl80211Command::Other(200), message.cmd);
    assert_eq!(
        vec![
            Nl80211Attr::Wiphy(0x1234_5678),
            Nl80211Attr::Other(DefaultNla::new(400, vec![1, 2, 3, 4])),
        ],
        message.attributes
    );
}

#[test]
fn malformed_known_attribute_returns_decode_error() {
    // FRAME with an IFINDEX NLA whose declared one-byte value is too short for
    // u32. Raw generic-netlink parsing succeeds; nl80211 attribute parsing does
    // not.
    let raw = [
        0x1c, 0, 0, 0, 0x32, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66,
        0x55, 59, 1, 0, 0, 5, 0, 3, 0, 7, 0, 0, 0,
    ];
    let message = NetlinkMessage::<RawGenlMessage>::deserialize(raw).unwrap();
    let error = Nl80211Event::parse_detailed(message).unwrap_err();
    assert_eq!(crate::ErrorKind::DecodeError, error.kind());
    assert!(error.to_string().contains("IFINDEX"));
}

#[test]
fn netlink_error_payload_is_visible_with_redacted_echo() {
    // NLMSG_ERROR with -EINVAL and the original request's 16-byte netlink
    // header. Constructed independently from ErrorMessage's emitter.
    let raw = [
        0x24, 0, 0, 0, 2, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66,
        0x55, 0xea, 0xff, 0xff, 0xff, 0x1c, 0, 0, 0, 0x32, 0, 5, 0, 0x78, 0x56,
        0x34, 0x12, 0xef, 0xcd, 0xab, 0x90,
    ];
    let message = NetlinkMessage::<RawGenlMessage>::deserialize(raw).unwrap();
    let Err(Nl80211Error::NetlinkError {
        error,
        request: None,
    }) = Nl80211Event::parse_detailed(message)
    else {
        panic!("expected netlink error");
    };
    assert_eq!(-22, error.code);
    assert!(error.original_request.is_empty());
}
#[test]
fn test_unexpected_frame_request_and_event() {
    let request = crate::Nl80211UnexpectedFrameRequest::message(9);
    assert_eq!(Nl80211Command::UnexpectedFrame, request.cmd);
    assert_eq!(vec![Nl80211Attr::IfIndex(9)], request.attributes);
    assert_eq!(
        netlink_packet_core::NLM_F_REQUEST | netlink_packet_core::NLM_F_ACK,
        crate::Nl80211UnexpectedFrameRequest::header_flags()
    );

    let raw = vec![
        40, 0, 0, 0, 0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 83, 1, 0, 0, 8, 0,
        3, 0, 9, 0, 0, 0, 10, 0, 6, 0, 1, 2, 3, 4, 5, 6, 0, 0,
    ];
    match parse_event(&raw) {
        Nl80211Event::UnexpectedFrame(event) => {
            assert_eq!(9, event.if_index);
            assert_eq!([1, 2, 3, 4, 5, 6], event.transmitter);
            assert_eq!(Nl80211Command::UnexpectedFrame, event.message.cmd);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    let malformed = vec![
        28, 0, 0, 0, 0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 83, 1, 0, 0, 8, 0,
        3, 0, 9, 0, 0, 0,
    ];
    assert!(matches!(
        Nl80211Event::parse_detailed(
            NetlinkMessage::<RawGenlMessage>::deserialize(malformed).unwrap()
        ),
        Ok(Nl80211Event::Unknown(Nl80211Message {
            cmd: Nl80211Command::UnexpectedFrame,
            ..
        }))
    ));
}

// Frame TX status retains the frame, interface, cookie, and ACK flag.
#[test]
fn test_captured_frame_tx_status_event() {
    let raw = vec![
        0x64, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x3c, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x15, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd7, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00,
        0x22, 0x00, 0x33, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x58, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x5c, 0x00,
    ];
    match parse_event(&raw) {
        Nl80211Event::FrameTxStatus(event) => {
            assert_eq!(Some(471), event.if_index);
            assert_eq!(Some(90_194_313_217), event.wdev);
            assert_eq!(Some(2), event.cookie);
            assert!(event.acknowledged);
            assert_eq!(30, event.frame.len());
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn frame_rx_netdev_shape_from_kernel_source() {
    // Provenance: torvalds/linux 66498c75b4f8, nl80211.h:766-804,
    // 1737-3775,7458-7471 and nl80211.c
    // nl80211_send_mgmt():21988-22037. A netdev-backed RX emits both IFINDEX
    // and WDEV, then MHz frequency, its positive kHz remainder, signed signal,
    // frame, nonzero RX flags, RX timestamp, and ACK-TX timestamp. Delivery is
    // unicast to the frame-registration socket. The 0x32 family ID is dynamic.
    let raw = vec![
        0x88, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x3b, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x08, 0x00, 0x03, 0x00, 0x44, 0x33, 0x22, 0x11,
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x08, 0x00, 0x26, 0x00, 0x64, 0x14, 0x00, 0x00, 0x08, 0x00, 0x22, 0x01,
        0xfa, 0x00, 0x00, 0x00, 0x08, 0x00, 0x97, 0x00, 0xd1, 0xff, 0xff, 0xff,
        0x1e, 0x00, 0x33, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x50, 0x6f, 0x9a, 0x01,
        0x02, 0x03, 0x10, 0x00, 0x04, 0x09, 0x00, 0x00, 0x08, 0x00, 0xbc, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x40, 0x01, 0x48, 0x47, 0x46, 0x45,
        0x44, 0x43, 0x42, 0x41, 0x0c, 0x00, 0x3f, 0x01, 0x58, 0x57, 0x56, 0x55,
        0x54, 0x53, 0x52, 0x51,
    ];
    let frame = vec![
        0xd0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x10, 0x00,
        0x04, 0x09,
    ];
    let attributes = vec![
        Nl80211Attr::Wiphy(0x0102_0304),
        Nl80211Attr::IfIndex(0x1122_3344),
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211Attr::WiphyFreq(5220),
        Nl80211Attr::WiphyFreqOffset(250),
        Nl80211Attr::RxSignalDbm(-47),
        Nl80211Attr::Frame(frame.clone()),
        Nl80211Attr::RxMgmtFlags(3),
        Nl80211Attr::RxHwTimestamp(0x4142_4344_4546_4748),
        Nl80211Attr::TxHwTimestamp(0x5152_5354_5556_5758),
    ];
    let event = assert_event_fixture(
        Nl80211Message::new(Nl80211Command::Frame, attributes),
        &raw,
    );

    let Nl80211Event::FrameReceived(event) = event else {
        panic!("not a frame RX event")
    };
    assert_eq!(Some(0x1122_3344), event.if_index);
    assert_eq!(Some(0x0102_0304_0506_0708), event.wdev);
    assert!(
        event
            .attributes
            .contains(&Nl80211Attr::IfIndex(0x1122_3344))
    );
    assert!(
        event
            .attributes
            .contains(&Nl80211Attr::Wdev(0x0102_0304_0506_0708))
    );
    assert!(
        event
            .attributes
            .contains(&Nl80211Attr::WiphyFreqOffset(250))
    );
    assert_eq!(Some(5220), event.frequency_mhz);
    assert_eq!(Some(250), event.frequency_offset_khz);
    assert_eq!(Some(-47), event.signal_dbm);
    assert_eq!(Some(3), event.rx_mgmt_flags);
    assert_eq!(Some(0x4142_4344_4546_4748), event.rx_hw_timestamp);
    assert_eq!(Some(0x5152_5354_5556_5758), event.tx_hw_timestamp);
    assert_eq!(frame, event.frame);
}

#[test]
fn frame_rx_non_netdev_shape_from_kernel_source() {
    // Provenance: torvalds/linux 66498c75b4f8, nl80211.h:766-804,
    // 1737-3775 and nl80211.c nl80211_send_mgmt():21988-22037. A non-netdev
    // RX omits IFINDEX but still emits WDEV, frequency, a zero frequency
    // offset, and the frame. Zero signal, flags, and timestamps are omitted.
    let raw = vec![
        0x58, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x3b, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x08, 0x00, 0x26, 0x00, 0x85, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x22, 0x01, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x33, 0x00,
        0xd0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x10, 0x00,
        0x04, 0x09, 0x00, 0x00,
    ];
    let frame = vec![
        0xd0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x10, 0x00,
        0x04, 0x09,
    ];
    let event = assert_event_fixture(
        Nl80211Message::new(
            Nl80211Command::Frame,
            vec![
                Nl80211Attr::Wiphy(0x0102_0304),
                Nl80211Attr::Wdev(0x0102_0304_0506_0708),
                Nl80211Attr::WiphyFreq(2437),
                Nl80211Attr::WiphyFreqOffset(0),
                Nl80211Attr::Frame(frame),
            ],
        ),
        &raw,
    );

    let Nl80211Event::FrameReceived(event) = event else {
        panic!("not a frame RX event")
    };
    assert_eq!(None, event.if_index);
    assert_eq!(Some(0x0102_0304_0506_0708), event.wdev);
    assert!(
        !event
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, Nl80211Attr::IfIndex(_)))
    );
    assert!(event.attributes.contains(&Nl80211Attr::WiphyFreqOffset(0)));
    assert_eq!(Some(2437), event.frequency_mhz);
    assert_eq!(Some(0), event.frequency_offset_khz);
    assert_eq!(None, event.signal_dbm);
    assert_eq!(None, event.rx_mgmt_flags);
    assert_eq!(None, event.rx_hw_timestamp);
    assert_eq!(None, event.tx_hw_timestamp);
}

#[test]
fn frame_tx_status_netdev_shape_from_kernel_source() {
    // Provenance: torvalds/linux 66498c75b4f8, nl80211.h:797-804,
    // 1737-3775 and nl80211.c nl80211_frame_tx_status():22039-22118. A
    // netdev-backed status emits both IDs, frame, nonzero cookie, ACK flag,
    // TX timestamp, then ACK-RX timestamp. Unlike RX it emits no frequency,
    // offset, signal, or RX-management flags. Delivery is MLME multicast.
    let raw = vec![
        0x78, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x3c, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x08, 0x00, 0x03, 0x00, 0x44, 0x33, 0x22, 0x11,
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x1e, 0x00, 0x33, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x50, 0x6f, 0x9a, 0x01,
        0x02, 0x03, 0x20, 0x00, 0x04, 0x09, 0x00, 0x00, 0x0c, 0x00, 0x58, 0x00,
        0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, 0x04, 0x00, 0x5c, 0x00,
        0x0c, 0x00, 0x3f, 0x01, 0x78, 0x77, 0x76, 0x75, 0x74, 0x73, 0x72, 0x71,
        0x0c, 0x00, 0x40, 0x01, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
    ];
    let frame = vec![
        0xd0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x20, 0x00,
        0x04, 0x09,
    ];
    let attributes = vec![
        Nl80211Attr::Wiphy(0x0102_0304),
        Nl80211Attr::IfIndex(0x1122_3344),
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211Attr::Frame(frame.clone()),
        Nl80211Attr::Cookie(0x6162_6364_6566_6768),
        Nl80211Attr::Ack,
        Nl80211Attr::TxHwTimestamp(0x7172_7374_7576_7778),
        Nl80211Attr::RxHwTimestamp(0x1112_1314_1516_1718),
    ];
    let event = assert_event_fixture(
        Nl80211Message::new(Nl80211Command::FrameTxStatus, attributes),
        &raw,
    );

    let Nl80211Event::FrameTxStatus(event) = event else {
        panic!("not a frame TX-status event")
    };
    assert_eq!(Some(0x1122_3344), event.if_index);
    assert_eq!(Some(0x0102_0304_0506_0708), event.wdev);
    assert!(
        event
            .attributes
            .contains(&Nl80211Attr::IfIndex(0x1122_3344))
    );
    assert!(
        event
            .attributes
            .contains(&Nl80211Attr::Wdev(0x0102_0304_0506_0708))
    );
    assert_eq!(Some(0x6162_6364_6566_6768), event.cookie);
    assert!(event.acknowledged);
    assert_eq!(Some(0x7172_7374_7576_7778), event.tx_hw_timestamp);
    assert_eq!(Some(0x1112_1314_1516_1718), event.rx_hw_timestamp);
    assert_eq!(frame, event.frame);
}

#[test]
fn frame_tx_status_non_netdev_shape_from_kernel_source() {
    // Provenance: torvalds/linux 66498c75b4f8, nl80211.h:797-804,
    // 1737-3775 and nl80211.c nl80211_frame_tx_status():22039-22118. This
    // non-netdev, unacknowledged companion emits WDEV but no IFINDEX; false
    // ACK and zero timestamps are represented by absent attributes.
    let raw = vec![
        0x54, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x3c, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x1e, 0x00, 0x33, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x20, 0x00, 0x04, 0x09, 0x00, 0x00,
        0x0c, 0x00, 0x58, 0x00, 0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21,
    ];
    let event = assert_event_fixture(
        Nl80211Message::new(
            Nl80211Command::FrameTxStatus,
            vec![
                Nl80211Attr::Wiphy(0x0102_0304),
                Nl80211Attr::Wdev(0x0102_0304_0506_0708),
                Nl80211Attr::Frame(vec![
                    0xd0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
                    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x50, 0x6f, 0x9a, 0x01,
                    0x02, 0x03, 0x20, 0x00, 0x04, 0x09,
                ]),
                Nl80211Attr::Cookie(0x2122_2324_2526_2728),
            ],
        ),
        &raw,
    );

    let Nl80211Event::FrameTxStatus(event) = event else {
        panic!("not a frame TX-status event")
    };
    assert_eq!(None, event.if_index);
    assert_eq!(Some(0x0102_0304_0506_0708), event.wdev);
    assert!(
        !event
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, Nl80211Attr::IfIndex(_)))
    );
    assert_eq!(Some(0x2122_2324_2526_2728), event.cookie);
    assert!(!event.acknowledged);
    assert_eq!(None, event.tx_hw_timestamp);
    assert_eq!(None, event.rx_hw_timestamp);
}

#[test]
fn test_unmodeled_event_preserves_complete_message() {
    // NAN_NEXT_DW_NOTIFICATION with WIPHY and IFINDEX attributes.
    let raw = vec![
        0x24, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x9e, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
    ];
    match parse_event(&raw) {
        Nl80211Event::Unknown(message) => {
            assert_eq!(Nl80211Command::NanNextDwNotification, message.cmd);
            assert_eq!(
                vec![Nl80211Attr::Wiphy(18), Nl80211Attr::IfIndex(467)],
                message.attributes
            );
        }
        other => panic!("unexpected event: {other:?}"),
    }
}
