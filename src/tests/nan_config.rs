// SPDX-License-Identifier: MIT

// Authoritative, hand-built NAN configuration and band-array attributes from
// Linux commit 66498c75b4f8017f62d720d9b59675bdf3abce91. These literals do
// not use this crate's encoder to derive either attribute numbers or layout.
//
// The pinned UAPI calls the extended configuration children
// `NL80211_NAN_CONF_*`. Master preference and bands remain separate top-level
// `NL80211_ATTR_*` values rather than children of `NL80211_ATTR_NAN_CONFIG`.

use super::assert_attributes_fixture;
use crate::{
    Nl80211Attr, Nl80211BandType, Nl80211BandTypes, Nl80211NanBandConfig,
    Nl80211NanBandConfigAttr, Nl80211NanConfigAttr,
};

#[test]
fn nan_minimal_start_configuration_attributes() {
    // Provenance: include/uapi/linux/nl80211.h:1085-1095,2622-2633,
    // 3045-3049,3582-3585,3750-3752 and net/wireless/nl80211.c:960,
    // 16543-16593,16708-16714. START_NAN requires the top-level master
    // preference; its optional extended NAN_CONFIG nest may be empty.
    let raw = vec![
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x05, 0x00, 0xee, 0x00, 0x7f, 0x00, 0x00, 0x00, 0x04, 0x00, 0x56, 0x81,
    ];
    let expected = vec![
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211Attr::NanMasterPreference(0x7f),
        Nl80211Attr::NanConfig(Vec::new()),
    ];

    assert_attributes_fixture(expected, &raw);
}

#[test]
fn nan_config_with_all_non_array_children() {
    // Provenance: include/uapi/linux/nl80211.h:7800-7848 and
    // net/wireless/nl80211.c:673-689,16584-16664. This hand-built
    // NAN_CONFIG=342 nest includes every non-array child and intentionally
    // omits the optional band-config array.
    let raw = vec![
        0x40, 0x00, 0x56, 0x81, 0x0a, 0x00, 0x01, 0x00, 0x50, 0x6f, 0x9a, 0x01,
        0x12, 0x34, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00, 0x12, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x03, 0x00, 0xdd, 0x04, 0x00, 0x11, 0x22, 0x33, 0x00, 0x00,
        0x06, 0x00, 0x05, 0x00, 0x34, 0x12, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x64, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x08, 0x00,
    ];
    let expected = Nl80211Attr::NanConfig(vec![
        Nl80211NanConfigAttr::ClusterId([0x50, 0x6f, 0x9a, 0x01, 0x12, 0x34]),
        Nl80211NanConfigAttr::ExtraAttributes(vec![0x12, 0x00, 0x00]),
        Nl80211NanConfigAttr::VendorElements(vec![
            0xdd, 0x04, 0x00, 0x11, 0x22, 0x33,
        ]),
        Nl80211NanConfigAttr::ScanPeriod(0x1234),
        Nl80211NanConfigAttr::ScanDwellTime(100),
        Nl80211NanConfigAttr::DiscoveryBeaconInterval(100),
        Nl80211NanConfigAttr::NotifyDiscoveryWindow,
    ]);

    assert_attributes_fixture(vec![expected], &raw);
}

#[test]
fn nan_config_with_one_minimal_band_entry() {
    // Provenance: include/uapi/linux/nl80211.h:7750-7798,7813-7815 and
    // net/wireless/nl80211.c:655-663,682-683,16619-16647. BAND_CONFIGS is
    // nested, and its single index-1 array entry is independently nested;
    // only the mandatory per-entry BAND child is present.
    let raw = vec![
        0x14, 0x00, 0x56, 0x81, 0x10, 0x00, 0x04, 0x80, 0x0c, 0x00, 0x01, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::NanConfig(vec![
        Nl80211NanConfigAttr::BandConfigs(vec![Nl80211NanBandConfig::new(
            1,
            vec![Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band2GHz)],
        )]),
    ]);

    assert_attributes_fixture(vec![expected], &raw);
}

#[test]
fn nan_config_with_indexed_two_band_array() {
    // Provenance: include/uapi/linux/nl80211.h:1116-1127,2622-2633,
    // 5960-5979,7750-7848 and net/wireless/nl80211.c:655-689,
    // 16474-16540,16554-16647. This valid CHANGE_NAN_CONFIG attribute region
    // uses top-level BANDS, then index-1 2.4 GHz and index-2 5 GHz entries.
    let raw = vec![
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x08, 0x00, 0xef, 0x00, 0x03, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x56, 0x81,
        0x58, 0x00, 0x04, 0x80, 0x24, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0xc9, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x04, 0x00, 0xba, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x30, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x64, 0x14, 0x00, 0x00,
        0x05, 0x00, 0x03, 0x00, 0xce, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0xbf, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x06, 0x00,
    ];
    let expected = vec![
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211Attr::Bands(
            Nl80211BandTypes::Band2GHz | Nl80211BandTypes::Band5GHz,
        ),
        Nl80211Attr::NanConfig(vec![Nl80211NanConfigAttr::BandConfigs(vec![
            Nl80211NanBandConfig::new(
                1,
                vec![
                    Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band2GHz),
                    Nl80211NanBandConfigAttr::RssiClose(-55),
                    Nl80211NanBandConfigAttr::RssiMiddle(-70),
                    Nl80211NanBandConfigAttr::WakeDiscoveryWindow(3),
                ],
            ),
            Nl80211NanBandConfig::new(
                2,
                vec![
                    Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band5GHz),
                    Nl80211NanBandConfigAttr::Frequency(5220),
                    Nl80211NanBandConfigAttr::RssiClose(-50),
                    Nl80211NanBandConfigAttr::RssiMiddle(-65),
                    Nl80211NanBandConfigAttr::WakeDiscoveryWindow(2),
                    Nl80211NanBandConfigAttr::DisableScan,
                ],
            ),
        ])]),
    ];

    assert_attributes_fixture(expected, &raw);
}
