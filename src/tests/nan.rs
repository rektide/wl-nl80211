// SPDX-License-Identifier: MIT

use std::num::NonZeroU8;

use genetlink::message::RawGenlMessage;
use netlink_packet_core::{
    DefaultNla, Emitable, NetlinkMessage, NlaBuffer, Parseable,
};
use netlink_packet_generic::{GenlHeader, GenlMessage};

use crate::*;

fn roundtrip<T>(value: &T)
where
    T: netlink_packet_core::Nla
        + for<'a> Parseable<NlaBuffer<&'a [u8]>>
        + PartialEq
        + std::fmt::Debug,
{
    let mut raw = vec![0; value.buffer_len()];
    value.emit(&mut raw);
    let parsed =
        T::parse(&NlaBuffer::new_checked(raw.as_slice()).unwrap()).unwrap();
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

    let mut raw =
        vec![0; Nl80211NanBandConfigAttr::RssiClose(-55).buffer_len()];
    Nl80211NanBandConfigAttr::RssiClose(-55).emit(&mut raw);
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
        Nl80211NanPeerMap::new(1, 3, [0; 32]),
        Nl80211NanPeerMap {
            index: 5,
            attributes: vec![
                Nl80211NanPeerMapAttr::MapId(4),
                Nl80211NanPeerMapAttr::TimeSlots([0xff; 32]),
                Nl80211NanPeerMapAttr::Other(DefaultNla::new(20, vec![1])),
            ],
        },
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
        let buf = NlaBuffer::new_checked(raw.as_slice()).unwrap();
        assert!(Nl80211Attr::parse(&buf).is_err());
    }
    for kind in [238u16, 354, 361] {
        let raw = [4, 0, kind as u8, (kind >> 8) as u8];
        let buf = NlaBuffer::new_checked(raw.as_slice()).unwrap();
        assert!(Nl80211Attr::parse(&buf).is_err());
    }
    let short = [3u8, 0, 0, 0];
    assert!(NlaBuffer::new_checked(short.as_slice()).is_err());
}

#[test]
fn checked_request_payloads_enforce_schedule_structure() {
    let channel =
        Nl80211NanChannel::new(5220, Nl80211ChannelWidth::Mhz(20), [1; 6], 2);
    assert!(Nl80211NanLocalSchedule::new(
        [1; 32],
        vec![channel.clone()],
        vec![1],
        false
    )
    .is_err());
    let local = Nl80211NanLocalSchedule::new(
        [0; 32],
        vec![channel.clone()],
        vec![1],
        true,
    )
    .unwrap();
    let local_message = Nl80211Message {
        cmd: Nl80211Command::NanSetLocalSched,
        attributes: {
            let mut attrs = vec![Nl80211Attr::Wdev(10)];
            attrs.extend(local.attributes());
            attrs
        },
    };
    assert_eq!(Nl80211Command::NanSetLocalSched, local_message.cmd);
    assert!(local_message
        .attributes
        .contains(&Nl80211Attr::NanScheduleDeferred));

    let map = Nl80211NanPeerMap::new(1, 1, [0; 32]);
    assert!(Nl80211NanPeerSchedule::new([2; 6], 3)
        .full_schedule(1, Vec::new(), vec![map.clone()])
        .is_err());
    assert!(Nl80211NanPeerSchedule::new([2; 6], 3)
        .full_schedule(
            1,
            vec![channel.clone()],
            vec![map.clone(), map.clone(), map.clone()]
        )
        .is_err());
    let peer = Nl80211NanPeerSchedule::new([2; 6], 3)
        .ulw(vec![4])
        .full_schedule(1, vec![channel], vec![map])
        .unwrap();
    let attrs = peer.attributes();
    assert!(attrs
        .iter()
        .any(|a| matches!(a, Nl80211Attr::NanSequenceId(1))));
    assert!(attrs
        .iter()
        .any(|a| matches!(a, Nl80211Attr::NanPeerMaps(v) if v.len() == 1)));

    let start =
        Nl80211NanStart::new(8, NonZeroU8::new(1).unwrap()).attributes();
    assert_eq!(
        start,
        vec![Nl80211Attr::Wdev(8), Nl80211Attr::NanMasterPreference(1)]
    );
    assert!(Nl80211NanChangeConfig::bands(8, Nl80211BandTypes::empty())
        .attributes()
        .contains(&Nl80211Attr::Bands(Nl80211BandTypes::empty())));
    assert!(Nl80211NanLocalSchedule::clear().is_clear());
}

#[test]
fn native_endian_scalars_are_emitted_in_native_order() {
    for (attr, expected) in [
        (Nl80211Attr::NanCommittedDw(0x1234), 0x1234u16),
        (Nl80211Attr::NanMaxChannelSwitchTime(0x5678), 0x5678u16),
    ] {
        let mut raw = vec![0; attr.buffer_len()];
        attr.emit(&mut raw);
        assert_eq!(&expected.to_ne_bytes(), &raw[4..6]);
    }
}

#[test]
fn every_nan_event_command_dispatches_and_retains_message() {
    let cases = [
        (Nl80211Command::NanNextDwNotification, "next"),
        (Nl80211Command::NanClusterJoined, "cluster"),
        (Nl80211Command::NanSchedUpdateDone, "schedule"),
        (Nl80211Command::NanUlwUpdate, "ulw"),
        (Nl80211Command::NanChannelEvac, "evac"),
        (Nl80211Command::NanMatch, "match"),
    ];
    for (cmd, expected) in cases {
        let event = parse_event(Nl80211Message {
            cmd,
            attributes: vec![Nl80211Attr::Wdev(9)],
        });
        let Nl80211Event::Nan(event) = event else {
            panic!("not a NAN event")
        };
        let actual = match event {
            Nl80211NanEvent::NextDw(_) => "next",
            Nl80211NanEvent::ClusterJoined(_) => "cluster",
            Nl80211NanEvent::ScheduleUpdateDone(_) => "schedule",
            Nl80211NanEvent::UlwUpdate(_) => "ulw",
            Nl80211NanEvent::ChannelEvac(_) => "evac",
            Nl80211NanEvent::Match(_) => "match",
            Nl80211NanEvent::FunctionTerminated(_) => "termination",
        };
        assert_eq!(expected, actual);
        assert_eq!(
            &[Nl80211Attr::Wdev(9)],
            event.message().attributes.as_slice()
        );
    }

    let terminated = parse_event(Nl80211Message {
        cmd: Nl80211Command::DelNanFunction,
        attributes: vec![
            Nl80211Attr::Cookie(3),
            Nl80211Attr::NanFunction(vec![Nl80211NanFunctionAttr::InstanceId(
                4,
            )]),
        ],
    });
    assert!(matches!(
        terminated,
        Nl80211Event::Nan(Nl80211NanEvent::FunctionTerminated(_))
    ));
    let request_echo = parse_event(Nl80211Message {
        cmd: Nl80211Command::DelNanFunction,
        attributes: vec![Nl80211Attr::Cookie(3)],
    });
    assert!(matches!(request_echo, Nl80211Event::Unmodeled(_)));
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
    netlink.header.length = netlink.buffer_len() as u32;
    netlink.header.message_type = 0x30;
    let mut raw = vec![0; netlink.buffer_len()];
    netlink.emit(&mut raw);
    let raw_message =
        NetlinkMessage::<RawGenlMessage>::deserialize(&raw).unwrap();
    Nl80211Event::parse(raw_message).unwrap()
}
