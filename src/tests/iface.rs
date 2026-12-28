// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DefaultNla, Emitable, Nla, NlasIterator, Parseable, ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    ErrorKind, Nl80211Attr, Nl80211Command, Nl80211IfaceIdentity,
    Nl80211IfaceNetdev, Nl80211IfaceParsed, Nl80211IfaceRow, Nl80211Iftype,
    Nl80211Message,
};

fn parse_attrs(raw: &[u8]) -> Vec<Nl80211Attr> {
    NlasIterator::new(raw)
        .unwrap()
        .map(|nla| Nl80211Attr::parse(&nla).unwrap())
        .collect()
}

// Captured `NL80211_CMD_SET_INTERFACE` request from hostapd switching an
// interface to AP mode, addressed by wdev id.
#[test]
fn test_captured_set_interface_parsed() {
    let raw = vec![
        0x28, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x05, 0x00, 0x52, 0x71, 0xdc, 0x94,
        0xcc, 0xe4, 0x44, 0x61, 0x06, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    let attrs = parse_attrs(&raw[20..]);
    let parsed = Nl80211IfaceParsed::from(attrs.clone());
    assert_eq!(parsed.wdev, Some(0x17_0000_0001));
    assert_eq!(parsed.iftype, Some(Nl80211Iftype::Ap));

    let msg = parsed.build(Nl80211Command::SetInterface).unwrap();
    let mut expected = attrs;
    expected.sort_unstable_by_key(|attr| attr.kind_bare());
    assert_eq!(msg.attributes, expected);
}

// Independent hand-built little-endian nl80211 attribute layouts derived from
// Linux 66498c75b4f8017f62d720d9b59675bdf3abce91:
// - include/uapi/linux/nl80211.h (commands, attrs, iftypes)
// - net/wireless/nl80211.c `nl80211_send_iface` & `cfg80211_nan_cluster_joined`
// - net/wireless/nl80211.h `wdev_id`
// Each fixture includes the unmodeled `NL80211_ATTR_VIF_RADIO_MASK` (333)
// emitted by `nl80211_send_iface`.
const NL80211_CMD_NEW_INTERFACE_RAW: u8 = 7;
const NL80211_CMD_NAN_CLUSTER_JOINED_RAW: u8 = 159;
const NL80211_ATTR_VIF_RADIO_MASK: u16 = 333;

#[rustfmt::skip]
const K0_NAN_NMI: &[u8] = &[
    8, 0, 1, 0, 3, 0, 0, 0,                // WIPHY = 3
    8, 0, 5, 0, 12, 0, 0, 0,               // IFTYPE = NAN (12)
    12, 0, 153, 0, 1, 0, 0, 0, 3, 0, 0, 0, // WDEV = 0x3_0000_0001
    10, 0, 6, 0, 2, 0, 0, 0, 0, 1, 0, 0,   // MAC = 02:00:00:00:00:01
    8, 0, 46, 0, 17, 0, 0, 0,              // GENERATION = 17
    5, 0, 83, 0, 0, 0, 0, 0,               // 4ADDR = 0
    8, 0, 77, 1, 1, 0, 0, 0,               // VIF_RADIO_MASK (333) = 1
];

#[rustfmt::skip]
const K0_P2P_DEVICE: &[u8] = &[
    8, 0, 1, 0, 3, 0, 0, 0,                // WIPHY = 3
    8, 0, 5, 0, 10, 0, 0, 0,               // IFTYPE = P2P_DEVICE (10)
    12, 0, 153, 0, 3, 0, 0, 0, 3, 0, 0, 0, // WDEV = 0x3_0000_0003
    10, 0, 6, 0, 2, 0, 0, 0, 0, 3, 0, 0,   // MAC = 02:00:00:00:00:03
    8, 0, 46, 0, 17, 0, 0, 0,              // GENERATION = 17
    5, 0, 83, 0, 0, 0, 0, 0,               // 4ADDR = 0
    8, 0, 77, 1, 1, 0, 0, 0,               // VIF_RADIO_MASK (333) = 1
];

#[rustfmt::skip]
const K0_NAN_DATA_NDI: &[u8] = &[
    8, 0, 3, 0, 9, 0, 0, 0,                // IFINDEX = 9
    9, 0, 4, 0, 110, 100, 105, 48, 0, 0, 0, 0, // IFNAME = "ndi0"
    8, 0, 1, 0, 3, 0, 0, 0,                // WIPHY = 3
    8, 0, 5, 0, 13, 0, 0, 0,               // IFTYPE = NAN_DATA (13)
    12, 0, 153, 0, 2, 0, 0, 0, 3, 0, 0, 0, // WDEV = 0x3_0000_0002
    10, 0, 6, 0, 2, 0, 0, 0, 0, 2, 0, 0,   // MAC = 02:00:00:00:00:02
    8, 0, 46, 0, 17, 0, 0, 0,              // GENERATION = 17
    5, 0, 83, 0, 0, 0, 0, 0,               // 4ADDR = 0
    8, 0, 77, 1, 1, 0, 0, 0,               // VIF_RADIO_MASK (333) = 1
];

#[rustfmt::skip]
const K0_STATION: &[u8] = &[
    8, 0, 3, 0, 4, 0, 0, 0,                // IFINDEX = 4
    10, 0, 4, 0, 119, 108, 97, 110, 48, 0, 0, 0, // IFNAME = "wlan0"
    8, 0, 1, 0, 3, 0, 0, 0,                // WIPHY = 3
    8, 0, 5, 0, 2, 0, 0, 0,                // IFTYPE = STATION (2)
    12, 0, 153, 0, 4, 0, 0, 0, 3, 0, 0, 0, // WDEV = 0x3_0000_0004
    10, 0, 6, 0, 2, 0, 0, 0, 0, 4, 0, 0,   // MAC = 02:00:00:00:00:04
    8, 0, 46, 0, 17, 0, 0, 0,              // GENERATION = 17
    5, 0, 83, 0, 0, 0, 0, 0,               // 4ADDR = 0
    8, 0, 77, 1, 1, 0, 0, 0,               // VIF_RADIO_MASK (333) = 1
];

#[rustfmt::skip]
const K0_NAN_CLUSTER_JOINED: &[u8] = &[
    8, 0, 1, 0, 3, 0, 0, 0,                // WIPHY = 3
    12, 0, 153, 0, 1, 0, 0, 0, 3, 0, 0, 0, // WDEV = 0x3_0000_0001
    10, 0, 6, 0, 0x50, 0x6f, 0x9a, 1, 2, 3, 0, 0, // MAC = cluster ID
];

fn decode_k0_message(cmd: u8, bytes: &[u8]) -> Nl80211Message {
    let msg =
        Nl80211Message::parse_with_param(bytes, GenlHeader { cmd, version: 1 })
            .unwrap();
    let mut emitted = Vec::new();
    msg.emit(&mut emitted).unwrap();
    assert_eq!(emitted, bytes);
    msg
}

fn assert_has_vif_radio_mask(attrs: &[Nl80211Attr], expected: u32) {
    let radio_mask = attrs
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::Other(nla)
                if nla.kind_bare() == NL80211_ATTR_VIF_RADIO_MASK =>
            {
                Some(nla.value())
            }
            _ => None,
        })
        .expect("unmodeled VIF_RADIO_MASK must be retained");
    assert_eq!(radio_mask, expected.to_le_bytes());
}

#[test]
fn test_checked_new_interface_positive_rows() {
    let nmi = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_NMI);
    let p2p = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_P2P_DEVICE);
    let ndi = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_DATA_NDI);
    let sta = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_STATION);

    let nmi_row = Nl80211IfaceRow::try_from(&nmi).unwrap();
    assert_eq!(nmi_row.message(), &nmi);
    assert_has_vif_radio_mask(nmi_row.attributes(), 1);
    let nmi_id = nmi_row.identity().unwrap();
    assert_eq!(nmi_id.wiphy, 3);
    assert_eq!(nmi_id.wdev, 0x3_0000_0001);
    assert_eq!(nmi_id.iftype, Nl80211Iftype::Nan);
    assert_eq!(nmi_id.mac, [2, 0, 0, 0, 0, 1]);
    assert_eq!(nmi_id.generation, 17);
    assert_eq!(nmi_id.netdev, None);
    assert_eq!(nmi_id.message(), &nmi);
    assert_eq!(nmi_row.into_parsed(), Nl80211IfaceParsed::from(&nmi));

    let p2p_id = Nl80211IfaceIdentity::try_from(&p2p).unwrap();
    assert_eq!(p2p_id.wiphy, 3);
    assert_eq!(p2p_id.wdev, 0x3_0000_0003);
    assert_eq!(p2p_id.iftype, Nl80211Iftype::P2pDevice);
    assert_eq!(p2p_id.mac, [2, 0, 0, 0, 0, 3]);
    assert_eq!(p2p_id.generation, 17);
    assert_eq!(p2p_id.netdev, None);
    assert_has_vif_radio_mask(p2p_id.attributes(), 1);

    let ndi_row = Nl80211IfaceRow::try_from_new_interface(&ndi).unwrap();
    let ndi_id = ndi_row.identity().unwrap();
    assert_eq!(ndi_id.wiphy, 3);
    assert_eq!(ndi_id.wdev, 0x3_0000_0002);
    assert_eq!(ndi_id.iftype, Nl80211Iftype::NanData);
    assert_eq!(ndi_id.mac, [2, 0, 0, 0, 0, 2]);
    assert_eq!(ndi_id.generation, 17);
    assert_eq!(
        ndi_id.netdev,
        Some(Nl80211IfaceNetdev {
            if_index: 9,
            if_name: "ndi0",
        })
    );
    assert_has_vif_radio_mask(ndi_id.attributes(), 1);

    let sta_id = Nl80211IfaceIdentity::try_from_new_interface(&sta).unwrap();
    assert_eq!(sta_id.wiphy, 3);
    assert_eq!(sta_id.wdev, 0x3_0000_0004);
    assert_eq!(sta_id.iftype, Nl80211Iftype::Station);
    assert_eq!(sta_id.mac, [2, 0, 0, 0, 0, 4]);
    assert_eq!(sta_id.generation, 17);
    assert_eq!(
        sta_id.netdev,
        Some(Nl80211IfaceNetdev {
            if_index: 4,
            if_name: "wlan0",
        })
    );
    assert_has_vif_radio_mask(sta_id.attributes(), 1);

    // Non-netdev PD (`NL80211_IFTYPE_PD = 14`) also passes without netdev
    // attributes.
    let mut pd = nmi.clone();
    pd.attributes[1] = Nl80211Attr::Iftype(Nl80211Iftype::Pd);
    let pd_id = Nl80211IfaceIdentity::try_from_new_interface(&pd).unwrap();
    assert_eq!(pd_id.iftype, Nl80211Iftype::Pd);
    assert_eq!(pd_id.netdev, None);
}

#[test]
fn test_checked_new_interface_omissions_and_identical_repeats() {
    let nmi = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_NMI);
    let p2p = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_P2P_DEVICE);
    let ndi = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_DATA_NDI);
    let sta = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_STATION);

    for (msg, required_identity_attrs) in
        [(&nmi, 5usize), (&p2p, 5), (&ndi, 7), (&sta, 7)]
    {
        for idx in 0..required_identity_attrs {
            let mut missing = msg.clone();
            let removed = missing.attributes.remove(idx);

            // Structural validation still admits partial rows while preserving
            // access to the original message.
            let partial_row = Nl80211IfaceRow::try_from_new_interface(&missing)
                .expect("structural check should accept partial row");
            assert_eq!(partial_row.message(), &missing);

            // Profile-specific completeness rejects every omission.
            let err = partial_row.identity().unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::InvalidInput,
                "omitted {removed:?}"
            );

            // Repeating any identity attribute identically is invisible to the
            // permissive `Nl80211IfaceParsed` projection, yet rejected before
            // projection by `Nl80211IfaceRow`.
            let mut repeated = msg.clone();
            repeated.attributes.push(removed.clone());
            assert_eq!(
                Nl80211IfaceParsed::from(&repeated),
                Nl80211IfaceParsed::from(msg)
            );
            let err =
                Nl80211IfaceRow::try_from_new_interface(&repeated).unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::InvalidInput,
                "identical duplicate {removed:?}"
            );
        }
    }
}

#[test]
fn test_checked_new_interface_conflicting_duplicates() {
    let nmi = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_NMI);
    let ndi = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_DATA_NDI);

    // Appending the NDI's WDEV to the NMI row makes `Nl80211IfaceParsed` take
    // the last value silently, while `Nl80211IfaceRow` rejects the conflict.
    let mut wdev_conflict = nmi.clone();
    wdev_conflict
        .attributes
        .push(Nl80211Attr::Wdev(0x3_0000_0002));
    assert_eq!(
        Nl80211IfaceParsed::from(&wdev_conflict).wdev,
        Some(0x3_0000_0002)
    );
    let err =
        Nl80211IfaceRow::try_from_new_interface(&wdev_conflict).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // Conflicting repeats of every other identity attribute are also rejected.
    for extra in [
        Nl80211Attr::Wiphy(99),
        Nl80211Attr::Iftype(Nl80211Iftype::Station),
        Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0xff]),
        Nl80211Attr::Generation(999),
        Nl80211Attr::IfIndex(42),
        Nl80211Attr::IfName("other0".to_string()),
    ] {
        let mut conflicting = ndi.clone();
        conflicting.attributes.push(extra.clone());
        let err =
            Nl80211IfaceRow::try_from_new_interface(&conflicting).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidInput,
            "conflicting duplicate {extra:?}"
        );
    }
}

#[test]
fn test_checked_new_interface_rejects_wrong_commands() {
    let join = decode_k0_message(
        NL80211_CMD_NAN_CLUSTER_JOINED_RAW,
        K0_NAN_CLUSTER_JOINED,
    );
    assert_eq!(join.cmd, Nl80211Command::Other(159));

    // Permissive `Nl80211IfaceParsed` remains backward-compatible and exposes
    // the cluster ID in `mac`.
    let permissive = Nl80211IfaceParsed::from(&join);
    assert_eq!(permissive.wdev, Some(0x3_0000_0001));
    assert_eq!(permissive.mac, Some([0x50, 0x6f, 0x9a, 1, 2, 3]));

    // Checked row validation rejects by command before interpreting `MAC`.
    let err = Nl80211IfaceRow::try_from_new_interface(&join).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let err = Nl80211IfaceIdentity::try_from_new_interface(&join).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // Other interface commands carrying complete attributes are also rejected.
    let sta = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_STATION);
    for wrong_cmd in [
        Nl80211Command::GetInterface,
        Nl80211Command::SetInterface,
        Nl80211Command::DelInterface,
    ] {
        let wrong = Nl80211Message::new(wrong_cmd, sta.attributes.clone());
        let err = Nl80211IfaceRow::try_from_new_interface(&wrong).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
}

#[test]
fn test_checked_new_interface_netdev_pairing_rules() {
    let nmi = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_NMI);
    let p2p = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_P2P_DEVICE);
    let ndi = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_DATA_NDI);
    let sta = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_STATION);

    // Netdev rows with half-netdev (only IFINDEX or only IFNAME) or missing
    // both netdev attributes fail profile completeness.
    for netdev_msg in [&ndi, &sta] {
        let mut only_ifindex = netdev_msg.clone();
        only_ifindex
            .attributes
            .retain(|a| !matches!(a, Nl80211Attr::IfName(_)));
        assert_eq!(
            Nl80211IfaceIdentity::try_from_new_interface(&only_ifindex)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        let mut only_ifname = netdev_msg.clone();
        only_ifname
            .attributes
            .retain(|a| !matches!(a, Nl80211Attr::IfIndex(_)));
        assert_eq!(
            Nl80211IfaceIdentity::try_from_new_interface(&only_ifname)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        let mut neither = netdev_msg.clone();
        neither.attributes.retain(|a| {
            !matches!(a, Nl80211Attr::IfIndex(_) | Nl80211Attr::IfName(_))
        });
        assert_eq!(
            Nl80211IfaceIdentity::try_from_new_interface(&neither)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    // Non-netdev rows carrying both netdev fields or either half fail profile
    // completeness.
    let mut pd = nmi.clone();
    pd.attributes[1] = Nl80211Attr::Iftype(Nl80211Iftype::Pd);
    for non_netdev_msg in [&nmi, &p2p, &pd] {
        let mut with_both = non_netdev_msg.clone();
        with_both.attributes.extend_from_slice(&ndi.attributes[..2]);
        assert_eq!(
            Nl80211IfaceIdentity::try_from_new_interface(&with_both)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        let mut with_ifindex = non_netdev_msg.clone();
        with_ifindex.attributes.push(Nl80211Attr::IfIndex(9));
        assert_eq!(
            Nl80211IfaceIdentity::try_from_new_interface(&with_ifindex)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        let mut with_ifname = non_netdev_msg.clone();
        with_ifname
            .attributes
            .push(Nl80211Attr::IfName("ndi0".to_string()));
        assert_eq!(
            Nl80211IfaceIdentity::try_from_new_interface(&with_ifname)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
}

#[test]
fn test_checked_new_interface_full_width_ids_and_reused_ifindex() {
    // Full-width 64-bit WDEV and u32::MAX numeric identifiers.
    #[rustfmt::skip]
    const FULL_WIDTH_ROW: &[u8] = &[
        8, 0, 3, 0, 0xff, 0xff, 0xff, 0xff,       // IFINDEX = u32::MAX
        9, 0, 4, 0, 110, 100, 105, 48, 0, 0, 0, 0, // IFNAME = "ndi0"
        8, 0, 1, 0, 0xff, 0xff, 0xff, 0xff,       // WIPHY = u32::MAX
        8, 0, 5, 0, 13, 0, 0, 0,                  // IFTYPE = NAN_DATA
        12, 0, 153, 0, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, // WDEV
        10, 0, 6, 0, 2, 0, 0, 0, 0, 9, 0, 0,      // MAC
        8, 0, 46, 0, 0xff, 0xff, 0xff, 0xff,      // GENERATION = u32::MAX
        8, 0, 77, 1, 1, 0, 0, 0,                  // VIF_RADIO_MASK = 1
    ];
    let full_msg =
        decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, FULL_WIDTH_ROW);
    let full_id =
        Nl80211IfaceIdentity::try_from_new_interface(&full_msg).unwrap();
    assert_eq!(full_id.wiphy, u32::MAX);
    assert_eq!(full_id.wdev, 0xfedc_ba98_7654_3210);
    assert_eq!(full_id.generation, u32::MAX);
    assert_eq!(
        full_id.netdev,
        Some(Nl80211IfaceNetdev {
            if_index: u32::MAX,
            if_name: "ndi0",
        })
    );

    // Reused IFINDEX + IFNAME paired with a new WDEV produces a distinct
    // validated identity.
    let first =
        decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_NAN_DATA_NDI);
    let mut reused = first.clone();
    for attr in &mut reused.attributes {
        match attr {
            Nl80211Attr::Wdev(wdev) => *wdev = 0x3_0000_0009,
            Nl80211Attr::Mac(mac) => *mac = [2, 0, 0, 0, 0, 9],
            Nl80211Attr::Generation(gen_id) => *gen_id = 18,
            _ => {}
        }
    }
    let first_id =
        Nl80211IfaceIdentity::try_from_new_interface(&first).unwrap();
    let reused_id =
        Nl80211IfaceIdentity::try_from_new_interface(&reused).unwrap();
    assert_eq!(first_id.netdev, reused_id.netdev);
    assert_ne!(first_id.wdev, reused_id.wdev);
    assert_ne!(first_id, reused_id);
}

#[test]
fn test_checked_new_interface_invalid_values_and_malformed_identity_attrs() {
    let sta = decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, K0_STATION);

    // Zero IFINDEX.
    let mut zero_ifindex = sta.clone();
    zero_ifindex.attributes[0] = Nl80211Attr::IfIndex(0);
    assert_eq!(
        Nl80211IfaceRow::try_from_new_interface(&zero_ifindex)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    // Empty, too-long (>= IFNAMSIZ), and NUL-containing IFNAME values.
    for bad_name in
        [String::new(), "a".repeat(16), "wlan0\0trailing".to_string()]
    {
        let mut bad = sta.clone();
        bad.attributes[1] = Nl80211Attr::IfName(bad_name);
        assert_eq!(
            Nl80211IfaceRow::try_from_new_interface(&bad)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    // Maximum valid IFNAME length (`IFNAMSIZ - 1 == 15`).
    let mut max_name = sta.clone();
    max_name.attributes[1] = Nl80211Attr::IfName("a".repeat(15));
    let max_id =
        Nl80211IfaceIdentity::try_from_new_interface(&max_name).unwrap();
    assert_eq!(max_id.netdev.unwrap().if_name.len(), 15);

    // Zero WDEV.
    let mut zero_wdev = sta.clone();
    zero_wdev.attributes[4] = Nl80211Attr::Wdev(0);
    assert_eq!(
        Nl80211IfaceRow::try_from_new_interface(&zero_wdev)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    // Unspecified IFTYPE.
    let mut unspec_iftype = sta.clone();
    unspec_iftype.attributes[3] =
        Nl80211Attr::Iftype(Nl80211Iftype::Unspecified);
    assert_eq!(
        Nl80211IfaceRow::try_from_new_interface(&unspec_iftype)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    // Malformed raw `Nl80211Attr::Other` carrying any identity attribute kind.
    for identity_kind in [1u16, 3, 4, 5, 6, 46, 153] {
        let mut malformed = sta.clone();
        malformed
            .attributes
            .push(Nl80211Attr::Other(DefaultNla::new(
                identity_kind,
                vec![0xaa, 0xbb],
            )));
        assert_eq!(
            Nl80211IfaceRow::try_from_new_interface(&malformed)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput,
            "malformed raw identity attribute kind {identity_kind}"
        );
    }
}

#[test]
fn test_checked_new_interface_preserves_future_attrs_and_unfamiliar_iftypes() {
    #[rustfmt::skip]
    const FUTURE_NON_NETDEV: &[u8] = &[
        8, 0, 1, 0, 3, 0, 0, 0,                // WIPHY = 3
        8, 0, 5, 0, 99, 0, 0, 0,               // IFTYPE = Other(99)
        12, 0, 153, 0, 7, 0, 0, 0, 3, 0, 0, 0, // WDEV = 0x3_0000_0007
        10, 0, 6, 0, 2, 0, 0, 0, 0, 7, 0, 0,   // MAC = 02:00:00:00:00:07
        8, 0, 46, 0, 21, 0, 0, 0,              // GENERATION = 21
        8, 0, 77, 1, 1, 0, 0, 0,               // VIF_RADIO_MASK (333) = 1
        8, 0, 88, 2, 0xde, 0xad, 0xbe, 0xef,   // synthetic future attr (600)
    ];
    let mut future_msg =
        decode_k0_message(NL80211_CMD_NEW_INTERFACE_RAW, FUTURE_NON_NETDEV);

    // Non-netdev unfamiliar iftype passes both structural and profile checks,
    // retaining all unknown attributes verbatim.
    let row = Nl80211IfaceRow::try_from_new_interface(&future_msg).unwrap();
    assert_eq!(row.parsed().iftype, Some(Nl80211Iftype::Other(99)));
    let id = row.identity().unwrap();
    assert_eq!(id.iftype, Nl80211Iftype::Other(99));
    assert_eq!(id.netdev, None);
    assert_has_vif_radio_mask(id.attributes(), 1);
    assert!(id.attributes().iter().any(|attr| matches!(
        attr,
        Nl80211Attr::Other(nla)
            if nla.kind_bare() == 600
                && nla.value() == [0xde, 0xad, 0xbe, 0xef]
    )));

    // Unfamiliar iftype with both IFINDEX and IFNAME also passes.
    let mut future_netdev = future_msg.clone();
    future_netdev.attributes.push(Nl80211Attr::IfIndex(12));
    future_netdev
        .attributes
        .push(Nl80211Attr::IfName("fut0".to_string()));
    let netdev_id =
        Nl80211IfaceIdentity::try_from_new_interface(&future_netdev).unwrap();
    assert_eq!(netdev_id.iftype, Nl80211Iftype::Other(99));
    assert_eq!(
        netdev_id.netdev,
        Some(Nl80211IfaceNetdev {
            if_index: 12,
            if_name: "fut0",
        })
    );

    // Unfamiliar iftype with half-netdev (IFINDEX only or IFNAME only) passes
    // structural validation but fails profile completeness.
    future_msg.attributes.push(Nl80211Attr::IfIndex(12));
    let half_row =
        Nl80211IfaceRow::try_from_new_interface(&future_msg).unwrap();
    assert_eq!(
        half_row.identity().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    future_msg.attributes.pop();
    future_msg
        .attributes
        .push(Nl80211Attr::IfName("fut0".to_string()));
    let half_row =
        Nl80211IfaceRow::try_from_new_interface(&future_msg).unwrap();
    assert_eq!(
        half_row.identity().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}
