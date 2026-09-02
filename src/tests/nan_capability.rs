// SPDX-License-Identifier: MIT

// Authoritative, hand-built NAN capability attributes from Linux commit
// 66498c75b4f8017f62d720d9b59675bdf3abce91. These literals do not use this
// crate's encoder to derive either attribute numbers or layout.

use netlink_packet_core::{DefaultNla, Emitable};

use super::assert_attributes_fixture;
use crate::{
    Nl80211Attr, Nl80211NanCapabilities, Nl80211NanCapabilitiesAttr,
    Nl80211NanPhyCapabilitiesAttr,
};

/// Parses the capability fixture through the typed view and asserts that
/// `to_attrs` reproduces the pinned bytes exactly.
fn roundtrip_capability_view(
    expected: &Nl80211Attr,
    raw: &[u8],
) -> Nl80211NanCapabilities {
    let children = match expected {
        Nl80211Attr::NanCapabilities(children) => children,
        _ => panic!("expected a NAN capabilities attribute"),
    };
    let view = Nl80211NanCapabilities::parse(children).unwrap();

    assert_attributes_fixture(
        vec![Nl80211Attr::NanCapabilities(view.to_attrs())],
        raw,
    );

    view
}

#[test]
fn nan_capabilities_without_optional_children() {
    // Provenance: include/uapi/linux/nl80211.h:3053-3056,9026-9076 and
    // net/wireless/nl80211.c:2957-2958,3012-3042. The outer attribute is
    // NL80211_ATTR_NAN_CAPABILITIES=344 with NLA_F_NESTED; both conditional
    // flags and the NAN-data-only PHY child are absent.
    let raw = vec![
        0x24, 0x00, 0x58, 0x81, 0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::NanCapabilities(vec![
        Nl80211NanCapabilitiesAttr::OperationMode(0x01),
        Nl80211NanCapabilitiesAttr::NumberOfAntennas(0x00),
        Nl80211NanCapabilitiesAttr::MaxChannelSwitchTime(0x0000),
        Nl80211NanCapabilitiesAttr::DeviceCapabilities(0x00),
    ]);

    assert_attributes_fixture(vec![expected.clone()], &raw);
    let view = roundtrip_capability_view(&expected, &raw);
    assert!(!view.configurable_sync);
    assert!(!view.userspace_de);
    assert_eq!(view.operation_mode, 0x01);
    assert_eq!(view.number_of_antennas, 0x00);
    assert_eq!(view.max_channel_switch_time, 0x0000);
    assert_eq!(view.device_capabilities, 0x00);
    assert!(view.phy.is_none());
    assert!(view.other.is_empty());
}

#[test]
fn nan_capabilities_with_ht_only_phy() {
    // Provenance: include/uapi/linux/nl80211.h:4598-4635,9026-9076,
    // include/linux/ieee80211-ht.h:63-83, and
    // net/wireless/nl80211.c:2950-2987,3012-3042. PHY is type 7 without
    // NLA_F_NESTED; HT is mandatory while the optional VHT and HE children
    // are absent.
    let raw = vec![
        0x54, 0x00, 0x58, 0x81, 0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x04, 0x00, 0x11, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00,
        0x01, 0x02, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x30, 0x00, 0x07, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x06, 0x00, 0x02, 0x00, 0x45, 0x23, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::NanCapabilities(vec![
        Nl80211NanCapabilitiesAttr::OperationMode(0x03),
        Nl80211NanCapabilitiesAttr::NumberOfAntennas(0x11),
        Nl80211NanCapabilitiesAttr::MaxChannelSwitchTime(0x0201),
        Nl80211NanCapabilitiesAttr::DeviceCapabilities(0x04),
        Nl80211NanCapabilitiesAttr::Phy(vec![
            Nl80211NanPhyCapabilitiesAttr::HtMcsSet([
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
                0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            ]),
            Nl80211NanPhyCapabilitiesAttr::HtCapabilities(0x2345),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(0x02),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(0x05),
        ]),
    ]);

    assert_attributes_fixture(vec![expected.clone()], &raw);
    let view = roundtrip_capability_view(&expected, &raw);
    assert_eq!(view.operation_mode, 0x03);
    assert_eq!(view.number_of_antennas, 0x11);
    assert_eq!(view.max_channel_switch_time, 0x0201);
    assert_eq!(view.device_capabilities, 0x04);
    let phy = view.phy.as_ref().unwrap();
    assert_eq!(
        phy.ht_mcs_set,
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
            0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ]
    );
    assert_eq!(phy.ht_capabilities, 0x2345);
    assert_eq!(phy.ht_ampdu_factor, 0x02);
    assert_eq!(phy.ht_ampdu_density, 0x05);
    assert!(phy.vht_mcs_set.is_none());
    assert!(phy.vht_capabilities.is_none());
    assert!(phy.he_mac.is_none());
    assert!(phy.he_phy.is_none());
    assert!(phy.he_mcs_set.is_none());
    assert!(phy.he_ppe.is_none());
    assert!(phy.other.is_empty());
}

#[test]
fn nan_capabilities_with_every_kernel_emitted_child() {
    // Provenance: include/uapi/linux/nl80211.h:4598-4635,9026-9076 and
    // net/wireless/nl80211.c:2950-3042. Struct-derived widths come from
    // include/linux/ieee80211-{ht.h:63-83,vht.h:67-90,he.h:64-75,101-126}
    // and include/net/cfg80211.h:374-392. Both flags and every HT/VHT/HE
    // child emitted by the pinned kernel are present.
    let raw = vec![
        0xbc, 0x00, 0x58, 0x81, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02, 0x00,
        0x05, 0x00, 0x03, 0x00, 0xa5, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0x42, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x34, 0x12, 0x00, 0x00,
        0x05, 0x00, 0x06, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x90, 0x00, 0x07, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x06, 0x00, 0x02, 0x00,
        0x45, 0x23, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x08, 0x00, 0x06, 0x00,
        0xef, 0xcd, 0xab, 0x89, 0x0a, 0x00, 0x07, 0x00, 0x20, 0x21, 0x22, 0x23,
        0x24, 0x25, 0x00, 0x00, 0x0f, 0x00, 0x08, 0x00, 0x30, 0x31, 0x32, 0x33,
        0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x00, 0x10, 0x00, 0x09, 0x00,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
        0x1d, 0x00, 0x0a, 0x00, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63,
        0x64, 0x65, 0x66, 0x67, 0x68, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::NanCapabilities(vec![
        Nl80211NanCapabilitiesAttr::ConfigurableSync,
        Nl80211NanCapabilitiesAttr::UserspaceDe,
        Nl80211NanCapabilitiesAttr::OperationMode(0xa5),
        Nl80211NanCapabilitiesAttr::NumberOfAntennas(0x42),
        Nl80211NanCapabilitiesAttr::MaxChannelSwitchTime(0x1234),
        Nl80211NanCapabilitiesAttr::DeviceCapabilities(0x5a),
        Nl80211NanCapabilitiesAttr::Phy(vec![
            Nl80211NanPhyCapabilitiesAttr::HtMcsSet([
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
                0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            ]),
            Nl80211NanPhyCapabilitiesAttr::HtCapabilities(0x2345),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(0x02),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(0x05),
            Nl80211NanPhyCapabilitiesAttr::VhtMcsSet([
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            ]),
            Nl80211NanPhyCapabilitiesAttr::VhtCapabilities(0x89ab_cdef),
            Nl80211NanPhyCapabilitiesAttr::HeMac(vec![
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
            ]),
            Nl80211NanPhyCapabilitiesAttr::HePhy(vec![
                0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
                0x3a,
            ]),
            Nl80211NanPhyCapabilitiesAttr::HeMcsSet(vec![
                0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
                0x4a, 0x4b,
            ]),
            Nl80211NanPhyCapabilitiesAttr::HePpe(vec![
                0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
                0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63,
                0x64, 0x65, 0x66, 0x67, 0x68,
            ]),
        ]),
    ]);

    assert_attributes_fixture(vec![expected.clone()], &raw);
    let view = roundtrip_capability_view(&expected, &raw);
    assert!(view.configurable_sync);
    assert!(view.userspace_de);
    assert_eq!(view.operation_mode, 0xa5);
    assert_eq!(view.number_of_antennas, 0x42);
    assert_eq!(view.max_channel_switch_time, 0x1234);
    assert_eq!(view.device_capabilities, 0x5a);
    let phy = view.phy.as_ref().unwrap();
    assert_eq!(phy.ht_capabilities, 0x2345);
    assert_eq!(
        phy.vht_mcs_set,
        Some([0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17])
    );
    assert_eq!(phy.vht_capabilities, Some(0x89ab_cdef));
    assert_eq!(phy.he_mac, Some([0x20, 0x21, 0x22, 0x23, 0x24, 0x25]));
    assert_eq!(
        phy.he_phy,
        Some([
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a,
        ])
    );
    assert_eq!(
        phy.he_mcs_set,
        Some([
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a,
            0x4b,
        ])
    );
    assert_eq!(
        phy.he_ppe,
        Some([
            0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a,
            0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65,
            0x66, 0x67, 0x68,
        ])
    );
    assert!(phy.other.is_empty());
}

// Synthetic vector: future child numbers must survive parse -> to_attrs in
// their original order at both nesting levels. Placed after the known
// children, where the pinned kernel would append any it grew.
#[test]
fn nan_capabilities_view_retains_unknown_children() {
    let attrs = vec![
        Nl80211NanCapabilitiesAttr::OperationMode(0x11),
        Nl80211NanCapabilitiesAttr::NumberOfAntennas(0x22),
        Nl80211NanCapabilitiesAttr::MaxChannelSwitchTime(0x0304),
        Nl80211NanCapabilitiesAttr::DeviceCapabilities(0x55),
        Nl80211NanCapabilitiesAttr::Phy(vec![
            Nl80211NanPhyCapabilitiesAttr::HtMcsSet([0; 16]),
            Nl80211NanPhyCapabilitiesAttr::HtCapabilities(0x0102),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(1),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(2),
            Nl80211NanPhyCapabilitiesAttr::Other(DefaultNla::new(77, vec![9])),
        ]),
        Nl80211NanCapabilitiesAttr::Other(DefaultNla::new(78, vec![10, 11])),
        Nl80211NanCapabilitiesAttr::Other(DefaultNla::new(79, vec![12])),
    ];
    let emitted = vec![Nl80211Attr::NanCapabilities(attrs.clone())];
    let mut raw = vec![0xff; emitted.as_slice().buffer_len()];
    emitted.as_slice().emit(&mut raw);
    assert_attributes_fixture(emitted, &raw);

    let view = Nl80211NanCapabilities::parse(&attrs).unwrap();
    assert_eq!(
        view.other,
        vec![
            Nl80211NanCapabilitiesAttr::Other(DefaultNla::new(
                78,
                vec![10, 11]
            )),
            Nl80211NanCapabilitiesAttr::Other(DefaultNla::new(79, vec![12])),
        ]
    );
    assert_eq!(
        view.phy.as_ref().unwrap().other,
        vec![Nl80211NanPhyCapabilitiesAttr::Other(DefaultNla::new(
            77,
            vec![9]
        ))]
    );
    assert_attributes_fixture(
        vec![Nl80211Attr::NanCapabilities(view.to_attrs())],
        &raw,
    );
}

// The pinned kernel never repeats a child; this pins the last-wins policy
// for crafted or malformed input.
#[test]
fn nan_capabilities_view_last_duplicate_wins() {
    let attrs = vec![
        Nl80211NanCapabilitiesAttr::OperationMode(0x01),
        Nl80211NanCapabilitiesAttr::NumberOfAntennas(0x02),
        Nl80211NanCapabilitiesAttr::MaxChannelSwitchTime(0x0003),
        Nl80211NanCapabilitiesAttr::DeviceCapabilities(0x04),
        Nl80211NanCapabilitiesAttr::Phy(vec![
            Nl80211NanPhyCapabilitiesAttr::HtMcsSet([1; 16]),
            Nl80211NanPhyCapabilitiesAttr::HtCapabilities(0x1111),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(1),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(1),
        ]),
        Nl80211NanCapabilitiesAttr::OperationMode(0x33),
        Nl80211NanCapabilitiesAttr::Phy(vec![
            Nl80211NanPhyCapabilitiesAttr::HtMcsSet([2; 16]),
            Nl80211NanPhyCapabilitiesAttr::HtCapabilities(0x2222),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(2),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(2),
        ]),
    ];
    let view = Nl80211NanCapabilities::parse(&attrs).unwrap();
    assert_eq!(view.operation_mode, 0x33);
    let phy = view.phy.unwrap();
    assert_eq!(phy.ht_mcs_set, [2; 16]);
    assert_eq!(phy.ht_capabilities, 0x2222);
    assert_eq!(phy.ht_ampdu_factor, 2);
    assert_eq!(phy.ht_ampdu_density, 2);
}

#[test]
fn nan_capabilities_view_rejects_structurally_invalid_children() {
    use Nl80211NanCapabilitiesAttr as Cap;

    // The kernel emits all four scalars unconditionally
    // (nl80211.c:3028-3035).
    let missing_scalar = vec![
        Cap::OperationMode(1),
        Cap::NumberOfAntennas(1),
        Cap::MaxChannelSwitchTime(1),
    ];
    assert!(Nl80211NanCapabilities::parse(&missing_scalar).is_err());

    // The HT group is mandatory inside PHY (WARN_ON, nl80211.c:2965-2967).
    let missing_ht = vec![
        Cap::OperationMode(1),
        Cap::NumberOfAntennas(1),
        Cap::MaxChannelSwitchTime(1),
        Cap::DeviceCapabilities(1),
        Cap::Phy(vec![Nl80211NanPhyCapabilitiesAttr::VhtMcsSet([0; 8])]),
    ];
    assert!(Nl80211NanCapabilities::parse(&missing_ht).is_err());

    // Fixed-width children reject wrong-length payloads.
    let bad_width = vec![
        Cap::OperationMode(1),
        Cap::NumberOfAntennas(1),
        Cap::MaxChannelSwitchTime(1),
        Cap::DeviceCapabilities(1),
        Cap::Phy(vec![
            Nl80211NanPhyCapabilitiesAttr::HtMcsSet([0; 16]),
            Nl80211NanPhyCapabilitiesAttr::HtCapabilities(0),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(0),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(0),
            Nl80211NanPhyCapabilitiesAttr::HeMac(vec![0; 5]),
        ]),
    ];
    assert!(Nl80211NanCapabilities::parse(&bad_width).is_err());
}
