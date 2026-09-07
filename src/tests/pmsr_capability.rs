// SPDX-License-Identifier: MIT

// AUTHORITY: src/timing/pmsr/mod.rs, torvalds/linux
// df2908090cda368b01ff43709f51890076c56157. This is source-derived data, NOT
// captures. C compiled against that header independently extracted PMSR and
// FTM enums, with WIPHY=1/IFINDEX=3/FRAME=51 anchors. Python struct.pack NLA
// emission generated FULL/MINIMAL/NO_FTM in the exact order and conditions of
// nl80211_send_pmsr_ftm_capa()/nl80211_send_pmsr_capa(), nl80211.c:2480-2702.
// The small independent NLA writer below assembles additional dirt/unknown
// cases using those extracted numeric IDs, never the Rust codec's constants.

use netlink_packet_core::{
    DefaultNla, Emitable, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::{
    Nl80211Attr, Nl80211PmsrAttr as Pmsr,
    Nl80211PmsrFtmAntennaCount as Antennas,
    Nl80211PmsrFtmCapabilityAttr as Ftm,
    Nl80211PmsrFtmRangingTypeCapabilityAttr as Ranging,
    Nl80211PmsrFtmRoleCapabilityAttr as Role,
    Nl80211PmsrTypeCapabilities as Family,
};

use super::assert_attributes_fixture;

const FULL: &[u8] = &[
    0xfc, 0x00, 0x11, 0x01, 0x08, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x02, 0x00, 0x04, 0x00, 0x03, 0x00, 0xe8, 0x00, 0x04, 0x00,
    0xe4, 0x00, 0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02, 0x00,
    0x04, 0x00, 0x03, 0x00, 0x04, 0x00, 0x04, 0x00, 0x08, 0x00, 0x05, 0x00,
    0x3f, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x0f, 0x20, 0x00, 0x00,
    0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x04, 0x00, 0x09, 0x00, 0x04, 0x00, 0x0a, 0x00,
    0x04, 0x00, 0x0b, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0e, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0f, 0x00, 0x03, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x10, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x18, 0x00, 0x13, 0x00, 0x04, 0x00, 0x15, 0x00,
    0x04, 0x00, 0x16, 0x00, 0x04, 0x00, 0x17, 0x00, 0x08, 0x00, 0x06, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x12, 0x00, 0x18, 0x00, 0x14, 0x00,
    0x04, 0x00, 0x15, 0x00, 0x04, 0x00, 0x16, 0x00, 0x04, 0x00, 0x17, 0x00,
    0x08, 0x00, 0x07, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x1a, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x1b, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x1c, 0x00, 0x64, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1d, 0x00,
    0xc8, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x18, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x04, 0x00, 0x02, 0x00, 0x04, 0x00, 0x19, 0x00, 0x08, 0x00, 0x1e, 0x00,
    0x30, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1f, 0x00, 0x0e, 0x00, 0x00, 0x00,
];

fn ftm_envelope(attributes: Vec<Ftm>) -> Nl80211Attr {
    Nl80211Attr::PeerMeasurements(vec![Pmsr::TypeCapabilities(vec![
        Family::Ftm(attributes),
    ])])
}

fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
    let length = 4 + payload.len();
    let mut raw = Vec::new();
    raw.extend_from_slice(&(length as u16).to_le_bytes());
    raw.extend_from_slice(&kind.to_le_bytes());
    raw.extend_from_slice(payload);
    raw.resize((length + 3) & !3, 0);
    raw
}

fn ftm_wire(children: &[u8]) -> Vec<u8> {
    nla(273, &nla(4, &nla(1, children)))
}

fn parse(raw: &[u8]) -> Result<Nl80211Attr, netlink_packet_core::DecodeError> {
    Nl80211Attr::parse(&NlaBuffer::new_checked(raw)?)
}

#[test]
fn pmsr_complete_capabilities_from_kernel_emitter() {
    // Every emitted field is present; all role modes are set, so role nests
    // and the legacy RSTA_SUPPORT flag appear. Role limits follow flags,
    // ISTA nest precedes RSTA_SUPPORT, antennas use u8, TYPE_CAPS follows
    // intervals, concurrent support precedes PD bitmaps. No nest is flagged.
    let expected = Nl80211Attr::PeerMeasurements(vec![
        Pmsr::MaxPeers(5),
        Pmsr::ReportApTsf,
        Pmsr::RandomizeMacAddr,
        Pmsr::TypeCapabilities(vec![Family::Ftm(vec![
            Ftm::Asap,
            Ftm::NonAsap,
            Ftm::RequestLci,
            Ftm::RequestCivicLocation,
            Ftm::Preambles(0x3f),
            Ftm::Bandwidths(0x200f),
            Ftm::MaxBurstsExponent(0),
            Ftm::MaxFtmsPerBurst(8),
            Ftm::TriggerBased,
            Ftm::NonTriggerBased,
            Ftm::Support6Ghz,
            Ftm::MaxTxLtfRepetitions(0),
            Ftm::MaxRxLtfRepetitions(1),
            Ftm::MaxTxSpaceTimeStreams(0),
            Ftm::MaxRxSpaceTimeStreams(3),
            Ftm::MaxTotalLtfTx(4),
            Ftm::MaxTotalLtfRx(8),
            Ftm::IstaCapabilities(vec![
                Role::NonTriggerBased,
                Role::TriggerBased,
                Role::Edca,
                Role::MaxPeersIsta(3),
            ]),
            Ftm::RstaSupport,
            Ftm::RstaCapabilities(vec![
                Role::NonTriggerBased,
                Role::TriggerBased,
                Role::Edca,
                Role::MaxPeersRsta(2),
            ]),
            Ftm::MaxNumTxAntennas(Antennas::U8(2)),
            Ftm::MaxNumRxAntennas(Antennas::U8(4)),
            Ftm::MinIntervalEdca(100),
            Ftm::MinIntervalNtb(200),
            Ftm::RangingTypeCapabilities(vec![
                Ranging::Infrastructure,
                Ranging::ProximityDetection,
            ]),
            Ftm::ConcurrentIstaRsta,
            Ftm::PdPreambles(0x30),
            Ftm::PdBandwidths(0xe),
        ])]),
    ]);
    assert_attributes_fixture(vec![expected], FULL);
}

#[test]
fn pmsr_minimal_advertisement_preserves_zero_and_absence() {
    // ftm.supported=true; both ordinary bitmaps and four LTF/STS scalars are
    // unconditional, including zero. Negative max_bursts_exponent and zero
    // optional limits/intervals/antenna counts are omitted. No flags or roles.
    let raw = [
        0x44, 0x00, 0x11, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x38, 0x00, 0x04, 0x00, 0x34, 0x00, 0x01, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_attributes_fixture(
        vec![Nl80211Attr::PeerMeasurements(vec![
            Pmsr::MaxPeers(0),
            Pmsr::TypeCapabilities(vec![Family::Ftm(vec![
                Ftm::Preambles(0),
                Ftm::Bandwidths(0),
                Ftm::MaxTxLtfRepetitions(0),
                Ftm::MaxRxLtfRepetitions(0),
                Ftm::MaxTxSpaceTimeStreams(0),
                Ftm::MaxRxSpaceTimeStreams(0),
            ])]),
        ])],
        &raw,
    );
    // cap exists but ftm.supported=false: TYPE_CAPA is still emitted empty.
    assert_attributes_fixture(
        vec![Nl80211Attr::PeerMeasurements(vec![
            Pmsr::MaxPeers(1),
            Pmsr::TypeCapabilities(vec![]),
        ])],
        &[
            0x10, 0x00, 0x11, 0x01, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x04, 0x00, 0x04, 0x00,
        ],
    );
    // Empty envelope is structurally decodable, not promoted to a capability.
    assert_attributes_fixture(
        vec![Nl80211Attr::PeerMeasurements(vec![])],
        &[4, 0, 0x11, 1],
    );
}

#[test]
fn pmsr_unknowns_duplicates_and_peer_data_are_preserved() {
    // Unknown families and PEERS contents need not be valid capability NLAs.
    // Unknown type flags and order survive at every modeled nesting level.
    // NLA_F_NESTED and NLA_F_NET_BYTEORDER are mutually exclusive in Linux
    // (include/uapi/linux/netlink.h). Exercise each valid flag separately:
    // this unknown scalar uses network order; the unknown family is nested.
    let unknown_kind = 90 | 0x4000;
    let unknown = DefaultNla::new(unknown_kind, vec![0xff, 1]);
    let unknown_wire = nla(unknown_kind, &[0xff, 1]);
    let role_wire = [nla(21, &[]), nla(21, &[]), unknown_wire.clone()].concat();
    let type_wire = [nla(2, &[]), unknown_wire.clone()].concat();
    let ftm = [
        nla(5, &1u32.to_le_bytes()),
        nla(5, &0u32.to_le_bytes()),
        nla(19, &role_wire),
        nla(24, &type_wire),
        unknown_wire.clone(),
    ]
    .concat();
    let family_wire =
        [nla(1, &ftm), nla(99 | NLA_F_NESTED, &[0xff]), nla(99, &[0])].concat();
    let raw = nla(
        273,
        &[
            nla(1, &2u32.to_le_bytes()),
            nla(1, &0u32.to_le_bytes()),
            nla(4, &family_wire),
            nla(5 | NLA_F_NESTED, &[1, 2]),
            unknown_wire,
        ]
        .concat(),
    );
    assert_attributes_fixture(
        vec![Nl80211Attr::PeerMeasurements(vec![
            Pmsr::MaxPeers(2),
            Pmsr::MaxPeers(0),
            Pmsr::TypeCapabilities(vec![
                Family::Ftm(vec![
                    Ftm::Preambles(1),
                    Ftm::Preambles(0),
                    Ftm::IstaCapabilities(vec![
                        Role::NonTriggerBased,
                        Role::NonTriggerBased,
                        Role::Other(unknown.clone()),
                    ]),
                    Ftm::RangingTypeCapabilities(vec![
                        Ranging::ProximityDetection,
                        Ranging::Other(unknown.clone()),
                    ]),
                    Ftm::Other(unknown.clone()),
                ]),
                Family::Other(DefaultNla::new(99 | NLA_F_NESTED, vec![0xff])),
                Family::Other(DefaultNla::new(99, vec![0])),
            ]),
            Pmsr::Other(DefaultNla::new(5 | NLA_F_NESTED, vec![1, 2])),
            Pmsr::Other(unknown),
        ])],
        &raw,
    );
}

#[test]
fn pmsr_alternate_known_nest_flags_normalize_to_noflag() {
    let flags = NLA_F_NESTED;
    let raw = nla(
        273 | flags,
        &nla(
            4 | flags,
            &nla(1 | flags, &nla(20 | flags, &nla(7, &2u32.to_le_bytes()))),
        ),
    );
    let expected =
        ftm_envelope(vec![Ftm::RstaCapabilities(vec![Role::MaxPeersRsta(2)])]);
    assert_eq!(expected, parse(&raw).unwrap());
    let mut emitted = vec![0xff; expected.buffer_len()];
    expected.emit(&mut emitted);
    assert_eq!(ftm_wire(&nla(20, &nla(7, &2u32.to_le_bytes()))), emitted);
    assert_eq!(273, expected.kind());
}

#[test]
fn pmsr_scalar_and_flag_widths_are_strict_in_each_schema() {
    for kind in [1, 6, 7] {
        for length in [0, 1, 3, 5, 8] {
            assert!(parse(&nla(273, &nla(kind, &vec![0; length]))).is_err());
        }
    }
    for kind in [5, 6, 7, 8, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31] {
        for length in [0, 1, 3, 5, 8] {
            assert!(parse(&ftm_wire(&nla(kind, &vec![0; length]))).is_err());
        }
    }
    // Accept only emitted u8 or documented u32 antenna counts, no other width.
    for kind in [26, 27] {
        for length in [0, 2, 3, 5, 8] {
            assert!(parse(&ftm_wire(&nla(kind, &vec![0; length]))).is_err());
        }
    }
    for (nest, limit) in [(19, 6), (20, 7)] {
        for length in [0, 1, 3, 5, 8] {
            assert!(parse(&ftm_wire(&nla(
                nest,
                &nla(limit, &vec![0; length])
            )))
            .is_err());
        }
    }
    for payload in [&[0][..], &[1][..], &[0; 4][..]] {
        for kind in [2, 3] {
            assert!(parse(&nla(273, &nla(kind, payload))).is_err());
        }
        for kind in [1, 2, 3, 4, 9, 10, 11, 18, 25] {
            assert!(parse(&ftm_wire(&nla(kind, payload))).is_err());
        }
        for nest in [19, 20] {
            for flag in [21, 22, 23] {
                assert!(
                    parse(&ftm_wire(&nla(nest, &nla(flag, payload)))).is_err()
                );
            }
        }
        for flag in [1, 2] {
            assert!(parse(&ftm_wire(&nla(24, &nla(flag, payload)))).is_err());
        }
    }
}

#[test]
fn pmsr_malformed_known_nesting_rejected_at_every_depth() {
    for payload in [&[1, 2][..], &[3, 0, 1, 0][..], &[12, 0, 1, 0, 1][..]] {
        let raw = nla(273, payload);
        assert!(parse(&raw).is_err());
        assert!(parse(&nla(273, &nla(4, payload))).is_err());
        assert!(parse(&ftm_wire(payload)).is_err());
        for kind in [19, 20, 24] {
            assert!(parse(&ftm_wire(&nla(kind, payload))).is_err());
        }
    }
    // Each shortened outer packet must fail even before recursive parsing.
    for length in 0..FULL.len() {
        assert!(parse(&FULL[..length]).is_err());
    }
}

#[test]
fn pmsr_role_id_collisions_and_explicit_optional_zeroes() {
    let raw = ftm_wire(
        &[
            nla(6, &0x8000_0000u32.to_le_bytes()),
            nla(7, &0u32.to_le_bytes()),
            nla(19, &nla(6, &0u32.to_le_bytes())),
            nla(20, &nla(7, &u32::MAX.to_le_bytes())),
            nla(26, &[0]),
            nla(27, &[0]),
            nla(28, &0u32.to_le_bytes()),
            nla(29, &0u32.to_le_bytes()),
            nla(30, &0u32.to_le_bytes()),
            nla(31, &0u32.to_le_bytes()),
        ]
        .concat(),
    );
    assert_attributes_fixture(
        vec![ftm_envelope(vec![
            Ftm::Bandwidths(0x8000_0000),
            Ftm::MaxBurstsExponent(0),
            Ftm::IstaCapabilities(vec![Role::MaxPeersIsta(0)]),
            Ftm::RstaCapabilities(vec![Role::MaxPeersRsta(u32::MAX)]),
            Ftm::MaxNumTxAntennas(Antennas::U8(0)),
            Ftm::MaxNumRxAntennas(Antennas::U8(0)),
            Ftm::MinIntervalEdca(0),
            Ftm::MinIntervalNtb(0),
            Ftm::PdPreambles(0),
            Ftm::PdBandwidths(0),
        ])],
        &raw,
    );
    // The header declares outer IDs 6/7, though the pinned emitter places
    // them in role nests. This is a UAPI-numbering vector, not emitted shape.
    assert_attributes_fixture(
        vec![Nl80211Attr::PeerMeasurements(vec![
            Pmsr::MaxPeersIsta(1),
            Pmsr::MaxPeersRsta(2),
        ])],
        &nla(
            273,
            &[nla(6, &1u32.to_le_bytes()), nla(7, &2u32.to_le_bytes())]
                .concat(),
        ),
    );
    // Role-only ID 21 at FTM root must not become a top-level capability.
    assert_attributes_fixture(
        vec![ftm_envelope(vec![Ftm::Other(DefaultNla::new(21, vec![1]))])],
        &ftm_wire(&nla(21, &[1])),
    );
}

#[test]
fn pmsr_antenna_documented_u32_shape_retains_width_and_large_values() {
    // Header-only alternate, not a claim that the pinned emitter outputs it:
    // nl80211.h:8227-8232 says u32; nl80211.c:2604-2612 emits u8. Preserve
    // both shapes, including duplicates with different widths, without
    // narrowing 256 or u32::MAX to a byte.
    for value in [0, 256, u32::MAX] {
        let raw = ftm_wire(
            &[
                nla(26, &[0xff]),
                nla(26, &value.to_le_bytes()),
                nla(27, &value.to_le_bytes()),
                nla(27, &[0]),
            ]
            .concat(),
        );
        assert_attributes_fixture(
            vec![ftm_envelope(vec![
                Ftm::MaxNumTxAntennas(Antennas::U8(255)),
                Ftm::MaxNumTxAntennas(Antennas::U32(value)),
                Ftm::MaxNumRxAntennas(Antennas::U32(value)),
                Ftm::MaxNumRxAntennas(Antennas::U8(0)),
            ])],
            &raw,
        );
        assert_eq!(value, Antennas::U32(value).value());
    }
    assert_eq!(255, Antennas::U8(255).value());
}

#[test]
fn pmsr_role_schema_does_not_recursively_decode_ftm_nests() {
    let mut opaque = vec![0xff];
    for _ in 0..200 {
        opaque = nla(19, &opaque);
    }
    let raw = ftm_wire(&nla(19, &nla(19, &opaque)));
    assert_attributes_fixture(
        vec![ftm_envelope(vec![Ftm::IstaCapabilities(vec![
            Role::Other(DefaultNla::new(19, opaque)),
        ])])],
        &raw,
    );
}

#[test]
fn pmsr_invalid_simultaneous_type_flags_are_retained_on_parse() {
    // Linux netlink.h declares these flags mutually exclusive. The existing
    // packet-core 0.9 emitter clears NET_BYTEORDER when setting NESTED, so
    // invalid simultaneous flags cannot be promised lossless re-emission.
    // Do not weaken valid single-flag byte-equality tests to hide that; pin
    // the distinct parse-retention property for this malformed raw shape.
    let kind = 90 | NLA_F_NESTED | 0x4000;
    assert_eq!(
        Nl80211Attr::PeerMeasurements(vec![Pmsr::Other(DefaultNla::new(
            kind,
            vec![9]
        ))]),
        parse(&nla(273, &nla(kind, &[9]))).unwrap()
    );
}
