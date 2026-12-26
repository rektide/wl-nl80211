// SPDX-License-Identifier: MIT

use std::num::NonZeroU8;

use genetlink::RawGenlMessage;
use netlink_packet_core::{
    DefaultNla, Emitable, NLA_F_NESTED, NetlinkMessage, Nla, NlaBuffer,
    Parseable,
};
use netlink_packet_generic::{GenlHeader, GenlMessage};

use crate::*;

fn roundtrip<T>(value: &T)
where
    T: netlink_packet_core::Nla
        + for<'a> Parseable<NlaBuffer<'a>>
        + PartialEq
        + std::fmt::Debug,
{
    let mut raw = Vec::new();
    value.emit(&mut raw).unwrap();
    let parsed = T::parse(&NlaBuffer::new(raw.as_slice()).unwrap()).unwrap();
    assert_eq!(value, &parsed);
}

#[test]
fn capabilities_and_phy_roundtrip_all_known_and_unknown_values() {
    let attrs = vec![
        Nl80211NanCapabilitiesAttr::ConfigurableSync,
        Nl80211NanCapabilitiesAttr::UserspaceDe,
        Nl80211NanCapabilitiesAttr::OperationMode(0xf3),
        Nl80211NanCapabilitiesAttr::NumberOfAntennas(0x21),
        Nl80211NanCapabilitiesAttr::MaxChannelSwitchTime(0x1234),
        Nl80211NanCapabilitiesAttr::DeviceCapabilities(0xe1),
        Nl80211NanCapabilitiesAttr::Phy(vec![
            Nl80211NanPhyCapabilitiesAttr::HtMcsSet([1; 16]),
            Nl80211NanPhyCapabilitiesAttr::HtCapabilities(0x1234),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(2),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(3),
            Nl80211NanPhyCapabilitiesAttr::VhtMcsSet([4; 8]),
            Nl80211NanPhyCapabilitiesAttr::VhtCapabilities(0x1234_5678),
            Nl80211NanPhyCapabilitiesAttr::HeMac(vec![1, 2]),
            Nl80211NanPhyCapabilitiesAttr::HePhy(vec![3, 4, 5]),
            Nl80211NanPhyCapabilitiesAttr::HeMcsSet(vec![6, 7]),
            Nl80211NanPhyCapabilitiesAttr::HePpe(vec![8]),
            Nl80211NanPhyCapabilitiesAttr::Other(DefaultNla::new(77, vec![9])),
        ]),
        Nl80211NanCapabilitiesAttr::Other(DefaultNla::new(78, vec![10, 11])),
    ];
    for attr in &attrs {
        roundtrip(attr);
    }
    roundtrip(&Nl80211Attr::NanCapabilities(attrs));

    let phy = Nl80211NanCapabilitiesAttr::Phy(Vec::new());
    let mut raw = Vec::new();
    phy.emit(&mut raw).unwrap();
    assert_eq!(7, u16::from_ne_bytes([raw[2], raw[3]]));
    let capabilities = Nl80211Attr::NanCapabilities(Vec::new());
    let mut raw = Vec::new();
    capabilities.emit(&mut raw).unwrap();
    assert_ne!(0, u16::from_ne_bytes([raw[2], raw[3]]) & NLA_F_NESTED);
}

#[test]
fn config_and_band_entries_preserve_signed_rssi_indices_and_unknowns() {
    let configs = vec![
        Nl80211NanBandConfig::new(
            7,
            vec![
                Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band5GHz),
                Nl80211NanBandConfigAttr::Frequency(5220),
                Nl80211NanBandConfigAttr::RssiClose(-55),
                Nl80211NanBandConfigAttr::RssiMiddle(-70),
                Nl80211NanBandConfigAttr::WakeDiscoveryWindow(3),
                Nl80211NanBandConfigAttr::DisableScan,
                Nl80211NanBandConfigAttr::Other(DefaultNla::new(42, vec![1])),
            ],
        ),
        Nl80211NanBandConfig::new(
            9,
            vec![Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band2GHz)],
        ),
    ];
    let attrs = vec![
        Nl80211NanConfigAttr::ClusterId([0x50, 0x6f, 0x9a, 1, 2, 3]),
        Nl80211NanConfigAttr::ExtraAttributes(vec![1, 2]),
        Nl80211NanConfigAttr::VendorElements(vec![3, 4]),
        Nl80211NanConfigAttr::BandConfigs(configs),
        Nl80211NanConfigAttr::ScanPeriod(0x1234),
        Nl80211NanConfigAttr::ScanDwellTime(0x5678),
        Nl80211NanConfigAttr::DiscoveryBeaconInterval(100),
        Nl80211NanConfigAttr::NotifyDiscoveryWindow,
        Nl80211NanConfigAttr::Other(DefaultNla::new(88, vec![5])),
    ];
    for attr in &attrs {
        roundtrip(attr);
    }
    roundtrip(&Nl80211Attr::NanConfig(attrs));

    let mut raw = Vec::new();
    Nl80211NanBandConfigAttr::RssiClose(-55)
        .emit(&mut raw)
        .unwrap();
    assert_eq!(raw[4], (-55i8) as u8);
}

#[test]
fn legacy_function_srf_filters_and_match_roundtrip() {
    let function = vec![
        Nl80211NanFunctionAttr::FunctionType(Nl80211NanFunctionType::Other(9)),
        Nl80211NanFunctionAttr::ServiceId([1, 2, 3, 4, 5, 6]),
        Nl80211NanFunctionAttr::PublishType(
            Nl80211NanPublishType::from_bits_retain(0x83),
        ),
        Nl80211NanFunctionAttr::PublishBroadcast,
        Nl80211NanFunctionAttr::SubscribeActive,
        Nl80211NanFunctionAttr::FollowUpId(3),
        Nl80211NanFunctionAttr::FollowUpRequestorId(4),
        Nl80211NanFunctionAttr::FollowUpDestination([6, 5, 4, 3, 2, 1]),
        Nl80211NanFunctionAttr::CloseRange,
        Nl80211NanFunctionAttr::Ttl(0x1234_5678),
        Nl80211NanFunctionAttr::ServiceInfo(vec![7, 8]),
        Nl80211NanFunctionAttr::ServiceResponseFilter(vec![
            Nl80211NanSrfAttr::Include,
            Nl80211NanSrfAttr::BloomFilter(vec![9, 10]),
            Nl80211NanSrfAttr::BloomFilterIndex(2),
            Nl80211NanSrfAttr::MacAddresses(vec![
                Nl80211NanIndexedMac {
                    index: 3,
                    address: [1; 6],
                },
                Nl80211NanIndexedMac {
                    index: 8,
                    address: [2; 6],
                },
            ]),
            Nl80211NanSrfAttr::Other(DefaultNla::new(55, vec![11])),
        ]),
        Nl80211NanFunctionAttr::RxMatchFilter(vec![
            Nl80211NanIndexedBytes::new(4, vec![1]),
            Nl80211NanIndexedBytes::new(6, vec![2, 3]),
        ]),
        Nl80211NanFunctionAttr::TxMatchFilter(vec![
            Nl80211NanIndexedBytes::new(2, vec![4]),
        ]),
        Nl80211NanFunctionAttr::InstanceId(5),
        Nl80211NanFunctionAttr::TerminationReason(
            Nl80211NanFunctionTerminationReason::Other(7),
        ),
        Nl80211NanFunctionAttr::Other(DefaultNla::new(99, vec![12])),
    ];
    for attr in &function {
        roundtrip(attr);
    }
    roundtrip(&Nl80211Attr::NanFunction(function.clone()));
    roundtrip(&Nl80211Attr::NanMatch(vec![
        Nl80211NanMatchAttr::LocalFunction(function.clone()),
        Nl80211NanMatchAttr::PeerFunction(function),
        Nl80211NanMatchAttr::Other(DefaultNla::new(7, vec![1])),
    ]));

    for attr in [
        Nl80211Attr::NanFunction(Vec::new()),
        Nl80211Attr::NanMatch(Vec::new()),
    ] {
        let mut raw = Vec::new();
        attr.emit(&mut raw).unwrap();
        assert_eq!(0, u16::from_ne_bytes([raw[2], raw[3]]) & NLA_F_NESTED);
    }
    let srf = Nl80211NanFunctionAttr::ServiceResponseFilter(Vec::new());
    let mut raw = Vec::new();
    srf.emit(&mut raw).unwrap();
    assert_ne!(0, u16::from_ne_bytes([raw[2], raw[3]]) & NLA_F_NESTED);
    for attr in [
        Nl80211NanMatchAttr::LocalFunction(Vec::new()),
        Nl80211NanMatchAttr::PeerFunction(Vec::new()),
    ] {
        let mut raw = Vec::new();
        attr.emit(&mut raw).unwrap();
        assert_eq!(0, u16::from_ne_bytes([raw[2], raw[3]]) & NLA_F_NESTED);
    }

    let bloom =
        Nl80211NanServiceResponseFilter::bloom(true, vec![1, 2], 3).unwrap();
    let request = Nl80211NanAddFunction::new(1, Vec::new())
        .service_response_filter(bloom)
        .attributes();
    assert!(matches!(
        &request[1],
        Nl80211Attr::NanFunction(attrs)
            if matches!(attrs.last(), Some(Nl80211NanFunctionAttr::ServiceResponseFilter(attrs)) if attrs.len() == 3)
    ));
    assert!(
        Nl80211NanServiceResponseFilter::bloom(false, Vec::new(), 0).is_err()
    );
    assert!(
        Nl80211NanServiceResponseFilter::mac_addresses(false, Vec::new())
            .is_err()
    );
}

#[test]
fn peer_maps_channels_and_all_top_level_nan_attributes_roundtrip() {
    let channel = vec![
        Nl80211Attr::WiphyFreq(5220),
        Nl80211Attr::ChannelWidth(Nl80211ChannelWidth::Mhz(80)),
        Nl80211Attr::CenterFreq1(5210),
        Nl80211Attr::NanChannelEntry([1, 2, 3, 4, 5, 6]),
        Nl80211Attr::NanRxNss(2),
        Nl80211Attr::Other(DefaultNla::new(400, vec![7])),
    ];
    let maps = vec![
        Nl80211NanPeerMap::new(1, 3, [0; 32]).unwrap(),
        Nl80211NanPeerMap::from_raw_attributes(
            5,
            vec![
                Nl80211NanPeerMapAttr::MapId(4),
                Nl80211NanPeerMapAttr::TimeSlots([0xff; 32]),
                Nl80211NanPeerMapAttr::Other(DefaultNla::new(20, vec![1])),
            ],
        ),
    ];
    for attr in [
        Nl80211Attr::NanMasterPreference(1),
        Nl80211Attr::NanFunction(Vec::new()),
        Nl80211Attr::NanMatch(Vec::new()),
        Nl80211Attr::NanConfig(Vec::new()),
        Nl80211Attr::NanNewCluster,
        Nl80211Attr::NanCapabilities(Vec::new()),
        Nl80211Attr::NanChannel(channel),
        Nl80211Attr::NanChannelEntry([1; 6]),
        Nl80211Attr::NanTimeSlots([2; 32]),
        Nl80211Attr::NanRxNss(3),
        Nl80211Attr::NanAvailability(vec![4, 5]),
        Nl80211Attr::NanScheduleDeferred,
        Nl80211Attr::NanScheduleUpdateSuccess,
        Nl80211Attr::NanNmiMac([6; 6]),
        Nl80211Attr::NanUlw(vec![7, 8]),
        Nl80211Attr::NanCommittedDw(0x1234),
        Nl80211Attr::NanSequenceId(9),
        Nl80211Attr::NanMaxChannelSwitchTime(0x5678),
        Nl80211Attr::NanPeerMaps(maps),
    ] {
        roundtrip(&attr);
    }
}

#[test]
fn malformed_fixed_values_are_rejected_without_panics() {
    for (kind, length) in [(352u16, 5usize), (353, 31), (358, 7)] {
        let mut raw = vec![0; 4 + length];
        raw[0..2].copy_from_slice(&((4 + length) as u16).to_ne_bytes());
        raw[2..4].copy_from_slice(&kind.to_ne_bytes());
        let buf = NlaBuffer::new(raw.as_slice()).unwrap();
        assert!(Nl80211Attr::parse(&buf).is_err());
    }
    for kind in [238u16, 354, 361] {
        let raw = [4, 0, kind as u8, (kind >> 8) as u8];
        let buf = NlaBuffer::new(raw.as_slice()).unwrap();
        assert!(Nl80211Attr::parse(&buf).is_err());
    }
    let short = [3u8, 0, 0, 0];
    assert!(NlaBuffer::new(short.as_slice()).is_err());
}

#[test]
fn checked_request_payloads_enforce_schedule_structure() {
    let channel = Nl80211NanChannel::new(
        5220,
        Nl80211ChannelWidth::Mhz(20),
        [1; 6],
        NonZeroU8::new(2).unwrap(),
    );
    assert!(
        Nl80211NanLocalSchedule::new(
            [1; 32],
            vec![channel.clone()],
            vec![1],
            false
        )
        .is_err()
    );
    let local = Nl80211NanLocalSchedule::new(
        [0; 32],
        vec![channel.clone()],
        vec![0x12, 0, 0],
        true,
    )
    .unwrap();
    let local_message =
        Nl80211Message::new(Nl80211Command::NanSetLocalSched, {
            let mut attrs = vec![Nl80211Attr::Wdev(10)];
            attrs.extend(local.attributes());
            attrs
        });
    assert_eq!(Nl80211Command::NanSetLocalSched, local_message.cmd);
    assert!(
        local_message
            .attributes
            .contains(&Nl80211Attr::NanScheduleDeferred)
    );

    assert!(
        Nl80211NanLocalSchedule::new(
            [NAN_SCHED_NOT_AVAILABLE; 32],
            vec![channel.clone()],
            vec![0x12, 0, 0],
            false,
        )
        .is_err()
    );
    assert!(Nl80211NanPeerMap::new(1, 16, [0; 32]).is_err());
    let map = Nl80211NanPeerMap::new(1, 1, [0; 32]).unwrap();
    assert!(
        Nl80211NanPeerSchedule::new([2; 6], 3)
            .full_schedule(1, Vec::new(), vec![map.clone()])
            .is_err()
    );
    let malformed = Nl80211NanPeerMap::from_raw_attributes(
        2,
        vec![Nl80211NanPeerMapAttr::MapId(1)],
    );
    assert!(
        Nl80211NanPeerSchedule::new([2; 6], 3)
            .full_schedule(1, vec![channel.clone()], vec![malformed])
            .is_err()
    );
    let duplicate_id = Nl80211NanPeerMap::new(2, 1, [0; 32]).unwrap();
    assert!(
        Nl80211NanPeerSchedule::new([2; 6], 3)
            .full_schedule(
                1,
                vec![channel.clone()],
                vec![map.clone(), duplicate_id]
            )
            .is_err()
    );
    let second_channel = Nl80211NanChannel::new(
        5240,
        Nl80211ChannelWidth::Mhz(20),
        [2; 6],
        NonZeroU8::new(1).unwrap(),
    );
    assert!(
        Nl80211NanPeerSchedule::new([2; 6], 3)
            .full_schedule(
                1,
                vec![channel.clone(), second_channel],
                vec![map.clone()]
            )
            .is_err()
    );
    assert!(
        Nl80211NanPeerSchedule::new([2; 6], 3)
            .full_schedule(
                1,
                vec![channel.clone()],
                vec![map.clone(), map.clone(), map.clone()]
            )
            .is_err()
    );
    assert!(
        Nl80211NanPeerSchedule::new([2; 6], 3)
            .ulw(vec![0x17, 16, 0])
            .is_err()
    );
    let mut ulw = vec![0x17, 16, 0];
    ulw.extend([0; 16]);
    let peer = Nl80211NanPeerSchedule::new([2; 6], 3)
        .ulw(ulw)
        .unwrap()
        .full_schedule(1, vec![channel], vec![map])
        .unwrap();
    let attrs = peer.attributes();
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, Nl80211Attr::NanSequenceId(1)))
    );
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, Nl80211Attr::NanPeerMaps(v) if v.len() == 1))
    );

    let start =
        Nl80211NanStart::new(8, NonZeroU8::new(1).unwrap()).attributes();
    assert_eq!(
        start,
        vec![Nl80211Attr::Wdev(8), Nl80211Attr::NanMasterPreference(1)]
    );
    assert!(
        Nl80211NanChangeConfig::bands(8, Nl80211BandTypes::empty())
            .attributes()
            .contains(&Nl80211Attr::Bands(Nl80211BandTypes::empty()))
    );
    assert!(Nl80211NanLocalSchedule::clear().is_clear());

    assert_eq!(
        Nl80211NanAddFunctionResponse {
            cookie: 44,
            instance_id: 3,
        },
        Nl80211NanAddFunctionResponse::from_message(&Nl80211Message::new(
            Nl80211Command::AddNanFunction,
            vec![
                Nl80211Attr::Cookie(44),
                Nl80211Attr::NanFunction(vec![
                    Nl80211NanFunctionAttr::InstanceId(3),
                ]),
            ]
        ))
        .unwrap()
    );
}

#[test]
fn native_endian_scalars_are_emitted_in_native_order() {
    for (attr, expected) in [
        (Nl80211Attr::NanCommittedDw(0x1234), 0x1234u16),
        (Nl80211Attr::NanMaxChannelSwitchTime(0x5678), 0x5678u16),
    ] {
        let mut raw = Vec::new();
        attr.emit(&mut raw).unwrap();
        assert_eq!(&expected.to_ne_bytes(), &raw[4..6]);
    }
}

#[test]
fn every_nan_event_exposes_typed_payload_and_retains_message() {
    let source = vec![Nl80211Attr::Wiphy(2), Nl80211Attr::Wdev(9)];

    let mut attributes = source.clone();
    attributes.push(Nl80211Attr::WiphyFreq(5220));
    let event = parse_event(Nl80211Message::new(
        Nl80211Command::NanNextDwNotification,
        attributes,
    ));
    let Nl80211Event::Nan(Nl80211NanEvent::NextDw(event)) = event else {
        panic!("not a next-DW event")
    };
    assert_eq!(5220, event.frequency_mhz);
    assert_eq!(source[1], event.message.attributes[1]);

    let mut attributes = source.clone();
    attributes.extend([Nl80211Attr::Mac([3; 6]), Nl80211Attr::NanNewCluster]);
    let event = parse_event(Nl80211Message::new(
        Nl80211Command::NanClusterJoined,
        attributes,
    ));
    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::ClusterJoined(event))
            if event.cluster_id == [3; 6] && event.new_cluster
    ));

    let mut attributes = source.clone();
    attributes.push(Nl80211Attr::NanScheduleUpdateSuccess);
    let event = parse_event(Nl80211Message::new(
        Nl80211Command::NanSchedUpdateDone,
        attributes,
    ));
    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::ScheduleUpdateDone(event))
            if event.success
    ));

    let mut attributes = source.clone();
    attributes.push(Nl80211Attr::NanUlw(vec![4, 5]));
    let event = parse_event(Nl80211Message::new(
        Nl80211Command::NanUlwUpdate,
        attributes,
    ));
    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::UlwUpdate(event))
            if event.ulw == Some(vec![4, 5])
    ));

    let mut attributes = source.clone();
    attributes
        .push(Nl80211Attr::NanChannel(vec![Nl80211Attr::WiphyFreq(5240)]));
    let event = parse_event(Nl80211Message::new(
        Nl80211Command::NanChannelEvac,
        attributes,
    ));
    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::ChannelEvac(event))
            if event.channel.frequency_mhz == 5240
                && event.channel.entry.is_none()
                && event.channel.rx_nss.is_none()
    ));

    let mut attributes = source.clone();
    attributes.extend([
        Nl80211Attr::Cookie(6),
        Nl80211Attr::Mac([7; 6]),
        Nl80211Attr::NanMatch(vec![Nl80211NanMatchAttr::LocalFunction(vec![
            Nl80211NanFunctionAttr::InstanceId(8),
        ])]),
    ]);
    let event =
        parse_event(Nl80211Message::new(Nl80211Command::NanMatch, attributes));
    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::Match(event))
            if event.cookie == 6 && event.peer == [7; 6] && event.functions.len() == 1
    ));

    let mut attributes = source;
    attributes.extend([
        Nl80211Attr::Cookie(10),
        Nl80211Attr::NanFunction(vec![
            Nl80211NanFunctionAttr::InstanceId(11),
            Nl80211NanFunctionAttr::TerminationReason(
                Nl80211NanFunctionTerminationReason::TtlExpired,
            ),
        ]),
    ]);
    let event = parse_event(Nl80211Message::new(
        Nl80211Command::DelNanFunction,
        attributes,
    ));
    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::FunctionTerminated(event))
            if event.cookie == 10 && event.instance_id == 11
                && event.reason == Nl80211NanFunctionTerminationReason::TtlExpired
    ));
}

#[test]
fn malformed_nan_event_payload_falls_back_to_unmodeled() {
    for cmd in [
        Nl80211Command::NanNextDwNotification,
        Nl80211Command::NanClusterJoined,
        Nl80211Command::NanChannelEvac,
        Nl80211Command::NanMatch,
        Nl80211Command::DelNanFunction,
    ] {
        let event = parse_event(Nl80211Message::new(
            cmd,
            vec![Nl80211Attr::Wiphy(2), Nl80211Attr::Wdev(9)],
        ));
        assert!(
            matches!(event, Nl80211Event::Unknown(message) if message.cmd == cmd)
        );
    }

    let message = Nl80211Message::new(
        Nl80211Command::NanChannelEvac,
        vec![
            Nl80211Attr::Wiphy(2),
            Nl80211Attr::Wdev(9),
            Nl80211Attr::NanChannel(vec![Nl80211Attr::ChannelWidth(
                Nl80211ChannelWidth::Mhz(20),
            )]),
        ],
    );
    let event = parse_event(message.clone());
    assert_eq!(event, Nl80211Event::Unknown(message));
}

#[test]
fn new_interface_builder_and_response_identity() {
    let attrs =
        Nl80211NewInterface::new(2, Nl80211Iftype::Nan, "nan0".to_owned())
            .socket_owner(true)
            .mac([3; 6])
            .build();
    assert!(attrs.contains(&Nl80211Attr::SocketOwner));
    assert!(attrs.contains(&Nl80211Attr::Mac([3; 6])));
    assert!(
        !Nl80211NewInterface::new(2, Nl80211Iftype::Nan, "nan0".to_owned(),)
            .socket_owner(false)
            .build()
            .contains(&Nl80211Attr::SocketOwner)
    );

    let identity = Nl80211NewInterfaceResponseIdentity::from_message(
        &Nl80211Message::new(
            Nl80211Command::NewInterface,
            vec![Nl80211Attr::Wdev(4), Nl80211Attr::IfIndex(5)],
        ),
    )
    .unwrap();
    assert_eq!(4, identity.wdev);
    assert_eq!(Some(5), identity.if_index);
    assert_eq!(
        None,
        Nl80211NewInterfaceResponseIdentity::from_message(
            &Nl80211Message::new(
                Nl80211Command::NewInterface,
                vec![Nl80211Attr::Wdev(4)]
            )
        )
        .unwrap()
        .if_index
    );
    assert!(
        Nl80211NewInterfaceResponseIdentity::from_message(
            &Nl80211Message::new(
                Nl80211Command::NewInterface,
                vec![Nl80211Attr::IfIndex(5)]
            )
        )
        .is_err()
    );
}

fn parse_event(message: Nl80211Message) -> Nl80211Event {
    let command = message.cmd.into();
    let genl = GenlMessage::new(
        GenlHeader {
            cmd: command,
            version: 1,
        },
        message,
        0x30,
    );
    let mut netlink = NetlinkMessage::from(genl);
    netlink.header.message_type = 0x30;
    let mut raw = Vec::new();
    netlink.emit(&mut raw).unwrap();
    let raw_message =
        NetlinkMessage::<RawGenlMessage>::deserialize(&raw).unwrap();
    Nl80211Event::parse_detailed(raw_message).unwrap()
}
