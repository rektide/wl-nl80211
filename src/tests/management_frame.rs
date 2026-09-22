// SPDX-License-Identifier: MIT

use genetlink::message::RawGenlMessage;
use netlink_packet_core::{
    DefaultNla, Emitable, NetlinkMessage, NlaBuffer, Parseable,
};

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Event, Nl80211Frame,
    Nl80211FrameWaitCancel, Nl80211InterfaceId, Nl80211RegisterFrame,
};

fn parse_event(raw: &[u8]) -> Nl80211Event {
    let message = NetlinkMessage::<RawGenlMessage>::deserialize(raw)
        .expect("deserialize exact fixture");
    Nl80211Event::parse(message).expect("parse exact fixture")
}

#[test]
fn interface_id_accessors_and_builder_replacement_are_unambiguous() {
    let if_index = Nl80211InterfaceId::from(7u32);
    assert_eq!(Some(7), if_index.if_index());
    assert_eq!(None, if_index.wdev());
    assert_eq!(Nl80211Attr::IfIndex(7), if_index.into_attr());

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
            Nl80211Attr::FrameType(0x00d0),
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
            &NlaBuffer::new_checked(raw)
                .expect("valid exact attribute fixture"),
        )
        .expect("parse attribute fixture");
        assert_eq!(expected, parsed);
        let mut emitted = vec![0; expected.buffer_len()];
        expected.emit(&mut emitted);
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
    let Nl80211Event::Unmodeled(message) = parse_event(&raw) else {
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
