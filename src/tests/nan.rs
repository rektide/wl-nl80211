// SPDX-License-Identifier: MIT

// Round-trip and builder tests for the NAN attribute families
// (capabilities, cluster configuration, channels/schedules, legacy
// offloaded-DE functions), the request builders, and the NAN events.
//
// The byte fixtures are hand-built netlink attributes (length, type,
// value, padded to 4-byte alignment) mirroring the kernel's nla_put wire
// format on little-endian hosts; see also tests/cqm.rs.

use genetlink::message::RawGenlMessage;
use netlink_packet_core::{
    Emitable, NlaBuffer, NetlinkMessage, Parseable,
};

use crate::mac::ETH_ALEN;
use crate::nan::{
    Nl80211NanBandConfig, Nl80211NanCapabilities, Nl80211NanChannel,
    Nl80211NanConfig, Nl80211NanFunction, Nl80211NanFunctionType,
    Nl80211NanMatch, Nl80211NanMatchFilter, Nl80211NanPeerMap,
    Nl80211NanPhyCapabilities, Nl80211NanPublishType, Nl80211NanSrf,
    Nl80211NanTermReason, Nl80211NanTimeSlots,
    NL80211_NAN_SCHED_NOT_AVAIL_SLOT,
};
use crate::{Nl80211Attr, Nl80211ChannelWidth, Nl80211NanStart};
use std::num::NonZeroU8;

fn assert_roundtrip(expected: Nl80211Attr, raw: Vec<u8>) {
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new_checked(&raw).unwrap()).unwrap(),
        "parse mismatch"
    );
    let mut buf = vec![0; expected.buffer_len()];
    expected.emit(&mut buf);
    assert_eq!(buf, raw, "emit mismatch");
}

// NL80211_ATTR_NAN_CAPABILITIES (344): userspace-DE device with two
// antennas, a 5 ms channel switch time, device capability bits 0x1f and an
// HT-only PHY group (MCS set abbreviated to four bytes here).
#[test]
fn test_nan_capabilities_roundtrip() {
    // Nested payload:
    //   CONFIGURABLE_SYNC flag (kind 0)
    //   USERSPACE_DE flag (kind 1)
    //   OP_MODE u8 = 3 (kind 2)
    //   NUM_ANTENNAS u8 = 2 (kind 3)
    //   MAX_CHANNEL_SWITCH_TIME u16 = 5000 (kind 4)
    //   CAPABILITIES u8 = 0x1f (kind 5)
    //   PHY nested (kind 6):
    //     HT_MCS_SET binary [1, 2, 3, 4] (kind 0)
    //     HT_CAPA u16 = 0x1234 (kind 1)
    //   Unknown vendor capability (kind 200) preserved as Other.
    let phy_payload = vec![
        // HT_MCS_SET
        0x08, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
        // HT_CAPA u16
        0x06, 0x00, 0x01, 0x00, 0x34, 0x12, 0x00, 0x00,
    ];
    let mut raw = vec![
        // CONFIGURABLE_SYNC flag
        0x04, 0x00, 0x00, 0x00,
        // USERSPACE_DE flag
        0x04, 0x00, 0x01, 0x00,
        // OP_MODE u8 = 3
        0x05, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00,
        // NUM_ANTENNAS u8 = 2
        0x05, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00,
        // MAX_CHANNEL_SWITCH_TIME u16 = 5000
        0x06, 0x00, 0x04, 0x00, 0x88, 0x13, 0x00, 0x00,
        // CAPABILITIES u8 = 0x1f
        0x05, 0x00, 0x05, 0x00, 0x1f, 0x00, 0x00, 0x00,
        // PHY nested
        ((phy_payload.len() + 4) as u8),
        0x00,
        0x06,
        0x80,
    ];
    raw.extend(phy_payload.clone());
    // unknown attribute kind 200 with one payload byte
    raw.extend([0x05, 0x00, 0xc8, 0x00, 0xaa, 0x00, 0x00, 0x00]);

    let caps = Nl80211NanCapabilities {
        configurable_sync: true,
        userspace_de: true,
        op_mode: Some(3),
        num_antennas: Some(2),
        max_channel_switch_time: Some(5000),
        device_capabilities: Some(0x1f),
        phy: Some(Nl80211NanPhyCapabilities {
            ht_mcs_set: Some(vec![1, 2, 3, 4]),
            ht_capa: Some(0x1234),
            ..Default::default()
        }),
        other: vec![netlink_packet_core::DefaultNla::new(
            200,
            vec![0xaa],
        )],
    };
    // Outer attribute: NAN_CAPABILITIES | NLA_F_NESTED (344 | 0x8000).
    let mut outer = vec![((raw.len() + 4) as u8), 0x00, 0x58, 0x81];
    outer.extend(raw);
    assert_roundtrip(Nl80211Attr::NanCapabilities(caps), outer);
}

// NL80211_ATTR_NAN_CONFIG (342): cluster ID, scan parameters, notify-DW and
// two per-band configurations carried as a nested array.
#[test]
fn test_nan_config_roundtrip() {
    // Band config entry 1: band 2.4 GHz (0), RSSI close -59, wake DW 2.
    let band_conf_1 = vec![
        // BAND u8 = 0
        0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // RSSI_CLOSE s8 = -59
        0x05, 0x00, 0x02, 0x00, 0xc5, 0x00, 0x00, 0x00,
        // WAKE_DW u8 = 2
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];
    // Band config entry 2: band 5 GHz (1) + discovery frequency 5560 MHz +
    // disable-scan flag.
    let band_conf_2 = vec![
        // BAND u8 = 1
        0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        // FREQ u16 = 5560
        0x06, 0x00, 0x01, 0x00, 0xb8, 0x15, 0x00, 0x00,
        // DISABLE_SCAN flag
        0x04, 0x00, 0x05, 0x00,
    ];
    // The nested array of band configs: entries carry nested kinds 1 and 2.
    let band_configs_payload_len = (band_conf_1.len() + 4)
        + (band_conf_2.len() + 4);

    let mut raw = vec![
        // CLUSTER_ID binary 6 bytes: 50-6f-9a-01-00-c0
        0x0a, 0x00, 0x00, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x00, 0xc0, 0x00,
        0x00,
        // BAND_CONFIGS nested array
        ((band_configs_payload_len + 4) as u8),
        0x00,
        0x03,
        0x80,
    ];
    // entry 1 (nested kind 1)
    raw.push((band_conf_1.len() + 4) as u8);
    raw.extend([0x00, 0x01, 0x80]);
    raw.extend(band_conf_1.iter().copied());
    // entry 2 (nested kind 2)
    raw.push((band_conf_2.len() + 4) as u8);
    raw.extend([0x00, 0x02, 0x80]);
    raw.extend(band_conf_2.iter().copied());
    // SCAN_PERIOD u16 = 3
    raw.extend([0x06, 0x00, 0x04, 0x00, 0x03, 0x00, 0x00, 0x00]);
    // SCAN_DWELL_TIME u16 = 128
    raw.extend([0x06, 0x00, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00]);
    // DISCOVERY_BEACON_INTERVAL u8 = 100
    raw.extend([0x05, 0x00, 0x06, 0x00, 0x64, 0x00, 0x00, 0x00]);
    // NOTIFY_DW flag
    raw.extend([0x04, 0x00, 0x07, 0x00]);

    let config = Nl80211NanConfig {
        cluster_id: Some([0x50, 0x6f, 0x9a, 0x01, 0x00, 0xc0]),
        extra_attrs: None,
        vendor_elems: None,
        band_configs: vec![
            Nl80211NanBandConfig {
                band: Some(0),
                rssi_close: Some(-59),
                wake_dw: Some(2),
                ..Default::default()
            },
            Nl80211NanBandConfig {
                band: Some(1),
                freq_5mhz: Some(5560),
                disable_scan: true,
                ..Default::default()
            },
        ],
        scan_period: Some(3),
        scan_dwell_time: Some(128),
        discovery_beacon_interval: Some(100),
        notify_dw: true,
        ..Default::default()
    };
    let mut outer = vec![((raw.len() + 4) as u8), 0x00, 0x56, 0x81];
    outer.extend(raw);
    assert_roundtrip(Nl80211Attr::NanConfig(config), outer);
}

// NL80211_ATTR_NAN_FUNC (240): a solicited+unsolicited publish with service
// ID, service info, TTL, a MAC-list SRF and RX match filters.
#[test]
fn test_nan_function_publish_roundtrip() {
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    // SRF payload: INCLUDE flag + MAC_ADDRS nested list with two entries
    // (kinds ignored by the kernel; emitted indexed from one).
    let mut srf_macs_payload = Vec::new();
    for (index, mac) in [mac_a, mac_b].iter().enumerate() {
        srf_macs_payload
            .extend_from_slice(&((ETH_ALEN + 4) as u16).to_le_bytes());
        srf_macs_payload.extend_from_slice(&((index as u16) + 1)
            .to_le_bytes());
        srf_macs_payload.extend_from_slice(mac);
    }
    let mut srf_payload = vec![
        // INCLUDE flag
        0x04, 0x00, 0x00, 0x00,
        // MAC_ADDRS nested
    ];
    srf_payload.push((srf_macs_payload.len() + 4) as u8);
    srf_payload.extend([0x00, 0x03, 0x80]);
    srf_payload.extend(srf_macs_payload.iter().copied());

    // RX match filter payload: two blobs at kinds 1 and 2.
    let rx_filter_payload = [
        // blob 1 "ab"
        0x06, 0x00, 0x01, 0x00, 0xab, 0x00, 0x00, 0x00,
        // blob 2 "cdef"
        0x08, 0x00, 0x02, 0x00, 0xcd, 0xef, 0x00, 0x00,
    ];

    let func_payload_len = 4 /* TYPE */
        + (4 + 6 + 2) /* SERVICE_ID */
        + (4 + 1 + 3) /* PUBLISH_TYPE */
        + (4 + 1 + 3) /* CLOSE_RANGE flag */
        + (4 + 4) /* TTL */
        + (4 + 2 + 2) /* SERVICE_INFO "hi" */
        + (srf_payload.len() + 4)
        + (rx_filter_payload.len() + 4);

    let mut raw = vec![
        // TYPE u8 = publish
        0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // SERVICE_ID: six bytes 12-34-56-78-9a-bc
        0x0a, 0x00, 0x01, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x00,
        0x00,
        // PUBLISH_TYPE u8 bits = SOLICITED|UNSOLICITED
        0x05, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00,
        // CLOSE_RANGE flag
        0x04, 0x00, 0x08, 0x00,
        // TTL u32 = 100 discovery windows
        0x08, 0x00, 0x09, 0x00, 0x64, 0x00, 0x00, 0x00,
        // SERVICE_INFO "hi"
        0x06, 0x00, 0x0a, 0x00, b'h', b'i', 0x00, 0x00,
    ];
    // SRF nested
    raw.push((srf_payload.len() + 4) as u8);
    raw.extend([0x00, 0x0b, 0x80]);
    raw.extend(srf_payload.iter().copied());
    // RX match filter nested
    raw.push((rx_filter_payload.len() + 4) as u8);
    raw.extend([0x00, 0x0c, 0x80]);
    raw.extend(rx_filter_payload);

    let function = Nl80211NanFunction {
        func_type: Some(Nl80211NanFunctionType::Publish),
        service_id: Some([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]),
        publish_type: Some(
            Nl80211NanPublishType::Solicited | Nl80211NanPublishType::Unsolicited,
        ),
        close_range: true,
        ttl: Some(100),
        service_info: Some(vec![b'h', b'i']),
        srf: Some(Nl80211NanSrf {
            include: true,
            mac_addrs: vec![mac_a, mac_b],
            ..Default::default()
        }),
        rx_match_filter: Some(Nl80211NanMatchFilter(vec![
            vec![0xab],
            vec![0xcd, 0xef],
        ])),
        ..Default::default()
    };

    let mut outer = vec![(func_payload_len as u8), 0x00, 0xf0, 0x81];
    outer.extend(raw);
    assert_roundtrip(Nl80211Attr::NanFunc(function), outer);
}

// A partial function decode: termination notifications only carry instance
// ID and reason.
#[test]
fn test_nan_function_partial_decode() {
    let raw = vec![
        // INSTANCE_ID u8 = 7
        0x05, 0x00, 0x0e, 0x00, 0x07, 0x00, 0x00, 0x00,
        // TERM_REASON u8 = TTL expired
        0x05, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    let parsed = Nl80211Attr::parse(&NlaBuffer::new_checked(&{
        let mut outer = vec![(raw.len() as u8 + 4), 0x00, 0xf0, 0x80];
        outer.extend(raw.iter().copied());
        outer
    })
    .unwrap())
    .unwrap();
    match parsed {
        Nl80211Attr::NanFunc(func) => {
            assert_eq!(Some(7), func.instance_id);
            assert_eq!(Some(Nl80211NanTermReason::TtlExpired), func.term_reason);
            assert_eq!(None, func.func_type);
        }
        other => panic!("unexpected attr: {other:?}"),
    }
}

// NL80211_ATTR_NAN_CHANNEL (351): frequency/width/center plus Channel Entry
// and RX NSS.
#[test]
fn test_nan_channel_roundtrip() {
    let raw = vec![
        // WIPHY_FREQ u32 = 2437
        0x08, 0x00, 0x26, 0x00, 0x85, 0x09, 0x00, 0x00,
        // CHANNEL_WIDTH u32 = 2 (NL80211_CHAN_WIDTH_40)
        0x08, 0x00, 0x9f, 0x00, 0x02, 0x00, 0x00, 0x00,
        // CENTER_FREQ1 u32 = 2437
        0x08, 0x00, 0xa0, 0x00, 0x85, 0x09, 0x00, 0x00,
        // CHANNEL_ENTRY: Wi-Fi Aware Table 100 bytes
        0x0a, 0x00, 0x60, 0x01, 0x51, 0x04, 0x86, 0x0a, 0x00, 0x08, 0x00,
        0x00,
        // RX_NSS u8 = 2
        0x05, 0x00, 0x62, 0x01, 0x02, 0x00, 0x00, 0x00,
    ];
    let channel = Nl80211NanChannel {
        freq_mhz: Some(2437),
        channel_width: Some(Nl80211ChannelWidth::Mhz(40)),
        center_freq1_mhz: Some(2437),
        entry: Some([0x51, 0x04, 0x86, 0x0a, 0x00, 0x08]),
        rx_nss: Some(2),
        ..Default::default()
    };
    let mut outer = vec![(raw.len() + 4) as u8, 0x00, 0x5f, 0x81];
    outer.extend(raw);
    assert_roundtrip(Nl80211Attr::NanChannel(channel), outer);
}

// NL80211_ATTR_NAN_TIME_SLOTS (353): exactly 32 bytes; slot 0 uses channel 1,
// everything else unscheduled.
#[test]
fn test_nan_time_slots_roundtrip() {
    let mut slots = [NL80211_NAN_SCHED_NOT_AVAIL_SLOT; 32];
    slots[0] = 1;
    slots[17] = 0;
    let mut raw = vec![0x24, 0x00, 0x61, 0x01];
    raw.extend(slots);
    assert_roundtrip(Nl80211Attr::NanTimeSlots(Nl80211NanTimeSlots(slots)), raw);

    // A well-formed attribute with a too-short payload must be rejected
    // instead of panicking.
    let short = vec![
        0x14, 0x00, 0x61, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert!(
        Nl80211Attr::parse(&NlaBuffer::new_checked(&short).unwrap()).is_err()
    );
}

// NL80211_ATTR_NAN_PEER_MAPS (363): one map with ID 3 referencing channel 0
// in slot 0.
#[test]
fn test_nan_peer_maps_roundtrip() {
    let mut slots = [NL80211_NAN_SCHED_NOT_AVAIL_SLOT; 32];
    slots[0] = 0;
    // map payload: MAP_ID u8=3 + TIME_SLOTS
    let mut map_payload =
        vec![0x25, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00];
    map_payload.extend(slots);
    // entries wrapper: one nested entry kind 1
    let mut maps_payload = vec![(map_payload.len() + 4) as u8, 0x00, 0x01, 0x80];
    maps_payload.extend(map_payload.iter().copied());

    let mut raw = vec![(maps_payload.len() + 4) as u8, 0x00, 0x6b, 0x81];
    raw.extend(maps_payload.iter().copied());

    let maps = vec![Nl80211NanPeerMap {
        map_id: Some(3),
        time_slots: Some(Nl80211NanTimeSlots(slots)),
        ..Default::default()
    }];
    assert_roundtrip(Nl80211Attr::NanPeerMaps(maps), raw);
}

// NL80211_ATTR_NAN_MATCH (241) round trip: local instance id + peer type /
// instance / service info.
#[test]
fn test_nan_match_roundtrip() {
    // FUNC_LOCAL: INSTANCE_ID u8 = 4
    let local_payload = vec![
        0x05, 0x00, 0x0e, 0x00, 0x04, 0x00, 0x00, 0x00,
    ];
    // FUNC_PEER: TYPE subscribe + INSTANCE_ID 9 + SERVICE_INFO "xy"
    let peer_payload = vec![
        0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0e, 0x00, 0x09, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x0a, 0x00, b'x', b'y', 0x00, 0x00,
    ];
    let mut raw = vec![
        ((local_payload.len() + 4) as u8),
        0x00,
        0x00,
        0x80,
    ];
    raw.extend(local_payload.iter().copied());
    raw.push((peer_payload.len() + 4) as u8);
    raw.extend([0x00, 0x01, 0x80]);
    raw.extend(peer_payload.iter().copied());

    let m = Nl80211NanMatch {
        local: Nl80211NanFunction {
            instance_id: Some(4),
            ..Default::default()
        },
        peer: Nl80211NanFunction {
            func_type: Some(Nl80211NanFunctionType::Subscribe),
            instance_id: Some(9),
            service_info: Some(vec![b'x', b'y']),
            ..Default::default()
        },
    };
    let mut outer = vec![(raw.len() + 4) as u8, 0x00, 0xf1, 0x80];
    outer.extend(raw);
    assert_roundtrip(Nl80211Attr::NanMatch(m), outer);
}

// START_NAN request builder: mandatory WDEV + master preference plus bands
// and extended config.
#[test]
fn test_nan_start_request_builder() {
    let attrs = Nl80211NanStart::new(0x0100000000000003, NonZeroU8::new(9).unwrap())
        .bands(crate::Nl80211BandTypes::all())
        .config(Nl80211NanConfig {
            notify_dw: true,
            ..Default::default()
        })
        .build();
    assert_eq!(attrs[0], Nl80211Attr::Wdev(0x0100000000000003));
    assert_eq!(attrs[1], Nl80211Attr::NanMasterPref(9));

    // Emit the full attribute stream to verify the wire format end-to-end.
    let expected: Vec<Nl80211Attr> = attrs;
    let len = expected.as_slice().buffer_len();
    let mut buf = vec![0u8; len];
    expected.as_slice().emit(&mut buf);
    // WDEV u64 LE
    assert_eq!(
        &buf[0..12],
        &[0x0c, 0x00, 0x99, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x01][..]
    );
    // MASTER_PREF u8 = 9
    assert_eq!(&buf[12..16], &[0x05, 0x00, 0xee, 0x00, 0x09, 0x00, 0x00, 0x00]);
    // BANDS bitmask follows; NOTIFY_DW flag inside nested NAN_CONFIG last.
    assert!(buf.ends_with(&[0x04, 0x00, 0x07, 0x00]));
}
