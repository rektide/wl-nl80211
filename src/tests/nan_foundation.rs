// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, NlaBuffer, Parseable};

use crate::{
    Nl80211Attr, Nl80211BandIftypeData, Nl80211Command, Nl80211Frame,
    Nl80211FrameWaitCancel, Nl80211IfMode, Nl80211IfType,
    Nl80211IfaceCombLimitAttribute, Nl80211Interface, Nl80211InterfaceId,
    Nl80211InterfaceType, Nl80211RegisterFrame,
};

#[test]
fn modern_nan_commands_preserve_uapi_numbers_and_gap() {
    let commands = [
        (158, Nl80211Command::NanNextDwNotification),
        (159, Nl80211Command::NanClusterJoined),
        (161, Nl80211Command::NanSetLocalSched),
        (162, Nl80211Command::NanSchedUpdateDone),
        (163, Nl80211Command::NanSetPeerSched),
        (164, Nl80211Command::NanUlwUpdate),
        (165, Nl80211Command::NanChannelEvac),
        (166, Nl80211Command::NanStartPd),
        (167, Nl80211Command::NanStopPd),
    ];

    for &(number, command) in &commands {
        assert_eq!(command, Nl80211Command::from(number));
        assert_eq!(number, u8::from(command));
    }
    assert_eq!(Nl80211Command::Other(160), Nl80211Command::from(160));

    assert_attr_roundtrip(&Nl80211Attr::SupportedCommand(
        commands.into_iter().map(|(_, command)| command).collect(),
    ));
}

#[test]
fn current_nan_interface_types_parse_and_emit_in_all_representations() {
    for (number, interface_type, mode, band_type) in [
        (
            13,
            Nl80211InterfaceType::NanData,
            Nl80211IfMode::NanData,
            Nl80211IfType::NanData,
        ),
        (
            14,
            Nl80211InterfaceType::Pd,
            Nl80211IfMode::Pd,
            Nl80211IfType::Pd,
        ),
    ] {
        assert_eq!(interface_type, Nl80211InterfaceType::from(number));
        assert_eq!(number, u32::from(interface_type));
        assert_eq!(mode, Nl80211IfMode::from(number as u16));
        assert_eq!(number as u16, u16::from(mode));
        assert_eq!(band_type, Nl80211IfType::from(number as u16));
        assert_eq!(number as u16, u16::from(&band_type));

        let attr = Nl80211Attr::IfType(interface_type);
        assert_attr_roundtrip(&attr);

        let supported = Nl80211Attr::SupportedIftypes(vec![mode]);
        assert_attr_roundtrip(&supported);

        let software = Nl80211Attr::SoftwareIftypes(vec![interface_type]);
        assert_attr_roundtrip(&software);

        let combination =
            Nl80211IfaceCombLimitAttribute::Iftypes(vec![interface_type]);
        let mut raw = vec![0; combination.buffer_len()];
        combination.emit(&mut raw);
        assert_eq!(
            combination,
            Nl80211IfaceCombLimitAttribute::parse(
                &NlaBuffer::new_checked(raw.as_slice()).unwrap()
            )
            .unwrap()
        );

        let band = Nl80211BandIftypeData::IfTypes(vec![band_type]);
        let mut raw = vec![0; band.buffer_len()];
        band.emit(&mut raw);
        assert_eq!(
            band,
            Nl80211BandIftypeData::parse(
                &NlaBuffer::new_checked(raw.as_slice()).unwrap()
            )
            .unwrap()
        );
    }
}

#[test]
fn interface_identity_converts_and_replaces_other_identity() {
    assert_eq!(
        Nl80211Attr::IfIndex(7),
        Nl80211InterfaceId::IfIndex(7).into_attr()
    );
    assert_eq!(
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211InterfaceId::Wdev(0x0102_0304_0506_0708).into_attr()
    );

    let attrs = Nl80211Frame::new(7)
        .interface_id(Nl80211InterfaceId::Wdev(9))
        .build();
    assert_eq!(attrs, vec![Nl80211Attr::Wdev(9)]);
}

#[test]
fn wdev_constructors_and_frame_options_emit_expected_attributes() {
    assert_eq!(
        Nl80211Frame::new_wdev(11)
            .duration(40)
            .dont_wait_for_ack(true)
            .frame(vec![1, 2])
            .build(),
        vec![
            Nl80211Attr::Frame(vec![1, 2]),
            Nl80211Attr::Duration(40),
            Nl80211Attr::DontWaitForAck,
            Nl80211Attr::Wdev(11),
        ]
    );
    assert_eq!(
        Nl80211RegisterFrame::new_wdev(12)
            .frame_type(0x00d0)
            .receive_multicast(true)
            .build(),
        vec![
            Nl80211Attr::FrameMatch(Vec::new()),
            Nl80211Attr::FrameType(0x00d0),
            Nl80211Attr::Wdev(12),
            Nl80211Attr::ReceiveMulticast,
        ]
    );
    assert_eq!(
        Nl80211Interface::new_wdev(13).build(),
        vec![Nl80211Attr::Wdev(13)]
    );
    assert_eq!(
        Nl80211FrameWaitCancel::new_wdev(14, 15).build(),
        vec![Nl80211Attr::Cookie(15), Nl80211Attr::Wdev(14)]
    );
}

#[test]
fn generic_nan_frame_attributes_roundtrip() {
    for attr in [
        Nl80211Attr::Duration(250),
        Nl80211Attr::DontWaitForAck,
        Nl80211Attr::RxSignalDbm(-73),
        Nl80211Attr::RxMgmtFlags(0x1020_3040),
        Nl80211Attr::ReceiveMulticast,
        Nl80211Attr::TxHwTimestamp(0x0102_0304_0506_0708),
        Nl80211Attr::RxHwTimestamp(0x1112_1314_1516_1718),
    ] {
        assert_attr_roundtrip(&attr);
    }
}

fn assert_attr_roundtrip(attr: &Nl80211Attr) {
    let mut raw = vec![0; attr.buffer_len()];
    attr.emit(&mut raw);
    assert_eq!(
        attr,
        &Nl80211Attr::parse(&NlaBuffer::new_checked(raw.as_slice()).unwrap())
            .unwrap()
    );
}
