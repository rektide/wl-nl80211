// SPDX-License-Identifier: MIT

//! Rendering only: no netlink operations and no inferred runtime support.

use wl_nl80211::{
    packet_core::{DefaultNla, Nla},
    Nl80211ChannelWidth, Nl80211PmsrAttr as Pmsr,
    Nl80211PmsrFtmAntennaCount as Antennas,
    Nl80211PmsrFtmCapabilityAttr as Ftm,
    Nl80211PmsrFtmRangingTypeCapabilityAttr as Ranging,
    Nl80211PmsrFtmRoleCapabilityAttr as Role,
    Nl80211PmsrTypeCapabilities as Family,
};

pub fn raw(label: &str, value: &DefaultNla) -> String {
    let mut payload = vec![0; value.value_len()];
    value.emit_value(&mut payload);
    format!(
        "{label}: kind {}, raw type {:#06x}, payload hex: {}",
        value.kind() & 0x3fff,
        value.kind(),
        hex::encode(payload)
    )
}

pub fn lines(attributes: &[Pmsr]) -> Vec<String> {
    let mut lines = vec!["  PEER_MEASUREMENTS envelope: present".into()];
    let capability_seen =
        attributes.iter().any(|a| !matches!(a, Pmsr::Other(_)));
    for attribute in attributes {
        match attribute {
            Pmsr::MaxPeers(value) => lines.push(format!("    MAX_PEERS: {value} peers per measurement request")),
            Pmsr::ReportApTsf => lines.push("    REPORT_AP_TSF: advertised (connected AP TSF in results)".into()),
            Pmsr::RandomizeMacAddr => lines.push("    RANDOMIZE_MAC_ADDR: advertised".into()),
            Pmsr::MaxPeersIsta(value) => lines.push(format!("    outer ISTA peer limit: {value} (UAPI ID; pinned emitter places it in ISTA_CAPS)")),
            Pmsr::MaxPeersRsta(value) => lines.push(format!("    outer RSTA peer limit: {value} (UAPI ID; pinned emitter places it in RSTA_CAPS)")),
            Pmsr::TypeCapabilities(families) => {
                lines.push("    TYPE_CAPA: advertised measurement families".into());
                let mut ftm_seen = false;
                for family in families {
                    match family {
                        Family::Ftm(attributes) => {
                            ftm_seen = true;
                            lines.extend(ftm_lines(attributes));
                        }
                        Family::Other(value) => lines.push(format!("      {}", raw("unmodeled measurement family", value))),
                        _ => lines.push(format!("      unmodeled family variant: {family:?}")),
                    }
                }
                if !ftm_seen {
                    lines.push("      FTM: not advertised in this TYPE_CAPA list".into());
                }
            }
            Pmsr::Other(value) => {
                let label = if value.kind() & 0x3fff == 5 {
                    "PEERS: unmodeled request/result content (not capabilities)"
                } else {
                    "unmodeled PMSR envelope attribute"
                };
                lines.push(format!("    {}", raw(label, value)));
            }
            _ => lines.push(format!("    unmodeled PMSR variant: {attribute:?}")),
        }
    }
    if !attributes.iter().any(|a| matches!(a, Pmsr::MaxPeers(_))) {
        lines.push("    MAX_PEERS: unavailable (attribute absent)".into());
    }
    if !attributes
        .iter()
        .any(|a| matches!(a, Pmsr::TypeCapabilities(_)))
    {
        lines.push("    TYPE_CAPA: unavailable (attribute absent; no family support inferred)".into());
    }
    for (flag, name) in [
        (Pmsr::ReportApTsf, "REPORT_AP_TSF"),
        (Pmsr::RandomizeMacAddr, "RANDOMIZE_MAC_ADDR"),
    ] {
        if !attributes.contains(&flag) {
            lines.push(format!(
                "    {name}: {}",
                if capability_seen {
                    "not advertised"
                } else {
                    "unavailable (no decoded capability fields)"
                }
            ));
        }
    }
    lines
}

fn bitmap(value: u32, preambles: bool) -> String {
    let mut names = Vec::new();
    for bit in 0..32 {
        if value & (1 << bit) == 0 {
            continue;
        }
        // AUTHORITY: timing/pmsr; nl80211.h:7941-7947 and :5559-5574.
        // C enum extraction verified these names/positions. Unknown bits are
        // displayed, not silently omitted or treated as known support.
        let name = if preambles {
            match bit {
                0 => "legacy".into(),
                1 => "HT".into(),
                2 => "VHT".into(),
                3 => "DMG".into(),
                4 => "HE".into(),
                _ => format!("unknown-bit-{bit}"),
            }
        } else {
            match Nl80211ChannelWidth::from(bit) {
                Nl80211ChannelWidth::NoHt20 => "20 MHz (non-HT)".into(),
                Nl80211ChannelWidth::Mhz80Plus80 => "80+80 MHz".into(),
                Nl80211ChannelWidth::Mhz(mhz) => format!("{mhz} MHz"),
                Nl80211ChannelWidth::Other(_) => format!("unknown-bit-{bit}"),
            }
        };
        names.push(name);
    }
    format!(
        "{value:#010x} [{}]",
        if names.is_empty() {
            "none".into()
        } else {
            names.join(", ")
        }
    )
}

fn ftm_lines(attributes: &[Ftm]) -> Vec<String> {
    let mut lines = vec!["      FTM: advertised capability family".into()];
    for attribute in attributes {
        let text = match attribute {
            Ftm::Asap => "ASAP: advertised".into(),
            Ftm::NonAsap => "non-ASAP: advertised".into(),
            Ftm::RequestLci => "request LCI: advertised".into(),
            Ftm::RequestCivicLocation => "request civic location: advertised".into(),
            Ftm::Preambles(v) => format!("preambles: {}", bitmap(*v, true)),
            Ftm::Bandwidths(v) => format!("bandwidths: {}", bitmap(*v, false)),
            Ftm::MaxBurstsExponent(v) => format!("maximum bursts exponent: {v} (zero means one burst)"),
            Ftm::MaxFtmsPerBurst(v) => format!("maximum FTMs per burst: {v} (explicit limit)"),
            Ftm::TriggerBased => "trigger-based ranging: advertised".into(),
            Ftm::NonTriggerBased => "non-trigger-based ranging: advertised".into(),
            Ftm::Support6Ghz => "6 GHz ranging: advertised".into(),
            Ftm::MaxTxLtfRepetitions(v) => format!("TX LTF repetitions: {v} (zero means one LTF/no repeats)"),
            Ftm::MaxRxLtfRepetitions(v) => format!("RX LTF repetitions: {v} (zero means one LTF/no repeats)"),
            Ftm::MaxTxSpaceTimeStreams(v) => format!("TX space-time streams: encoding {v} (zero-based; zero means one stream)"),
            Ftm::MaxRxSpaceTimeStreams(v) => format!("RX space-time streams: encoding {v} (zero-based; zero means one stream)"),
            Ftm::MaxTotalLtfTx(v) => format!("maximum total TX LTFs: {v}"),
            Ftm::MaxTotalLtfRx(v) => format!("maximum total RX LTFs: {v}"),
            Ftm::RstaSupport => "RSTA role: advertised (legacy flag; not AP responder configuration)".into(),
            Ftm::IstaCapabilities(role) => {
                lines.extend(role_lines("ISTA (initiator)", role));
                continue;
            }
            Ftm::RstaCapabilities(role) => {
                lines.extend(role_lines("RSTA (responder)", role));
                continue;
            }
            Ftm::RangingTypeCapabilities(types) => {
                lines.push("        TYPE_CAPS: ranging types (not measurement families)".into());
                for capability in types {
                    lines.push(format!("          {}", match capability {
                        Ranging::Infrastructure => "infrastructure ranging: advertised".into(),
                        Ranging::ProximityDetection => "peer-to-peer proximity detection (PD): advertised".into(),
                        Ranging::Other(value) => raw("unmodeled ranging-type attribute", value),
                        _ => format!("unmodeled ranging-type variant: {capability:?}"),
                    }));
                }
                for (flag, name) in [(Ranging::Infrastructure, "infrastructure"), (Ranging::ProximityDetection, "PD")] {
                    if !types.contains(&flag) {
                        lines.push(format!("          {name}: not advertised in this TYPE_CAPS nest"));
                    }
                }
                continue;
            }
            Ftm::ConcurrentIstaRsta => "concurrent ISTA/RSTA: advertised (requires RSTA support)".into(),
            Ftm::MaxNumTxAntennas(v) => format!("EDCA TX antennas: {}", antenna_count(*v)),
            Ftm::MaxNumRxAntennas(v) => format!("EDCA RX antennas: {}", antenna_count(*v)),
            Ftm::MinIntervalEdca(v) => format!("minimum EDCA interval: {v} ms (zero means unknown)"),
            Ftm::MinIntervalNtb(v) => format!("minimum NTB interval: {v} ms (zero means unknown)"),
            Ftm::PdPreambles(v) => format!("PD preambles: {} (requires PD type support)", bitmap(*v, true)),
            Ftm::PdBandwidths(v) => format!("PD bandwidths: {} (requires PD type support)", bitmap(*v, false)),
            Ftm::Other(value) => raw("unmodeled FTM capability", value),
            _ => format!("unmodeled FTM variant: {attribute:?}"),
        };
        lines.push(format!("        {text}"));
    }
    for (flag, name) in [
        (Ftm::Asap, "ASAP"),
        (Ftm::NonAsap, "non-ASAP"),
        (Ftm::RequestLci, "request LCI"),
        (Ftm::RequestCivicLocation, "request civic location"),
        (Ftm::TriggerBased, "trigger-based ranging"),
        (Ftm::NonTriggerBased, "non-trigger-based ranging"),
        (Ftm::Support6Ghz, "6 GHz ranging"),
        (Ftm::RstaSupport, "RSTA role"),
        (Ftm::ConcurrentIstaRsta, "concurrent ISTA/RSTA"),
    ] {
        if !attributes.contains(&flag) {
            lines.push(format!("        {name}: not advertised"));
        }
    }
    for (sample, name, absent) in [
        (
            Ftm::MaxBurstsExponent(0),
            "maximum bursts exponent",
            "no advertised limit",
        ),
        (
            Ftm::MaxFtmsPerBurst(0),
            "maximum FTMs per burst",
            "no advertised limit",
        ),
        (Ftm::Preambles(0), "preambles", "unavailable"),
        (Ftm::Bandwidths(0), "bandwidths", "unavailable"),
        (
            Ftm::MaxTxLtfRepetitions(0),
            "TX LTF repetitions",
            "unavailable; not zero",
        ),
        (
            Ftm::MaxRxLtfRepetitions(0),
            "RX LTF repetitions",
            "unavailable; not zero",
        ),
        (
            Ftm::MaxTxSpaceTimeStreams(0),
            "TX space-time streams",
            "unavailable; not zero",
        ),
        (
            Ftm::MaxRxSpaceTimeStreams(0),
            "RX space-time streams",
            "unavailable; not zero",
        ),
        (
            Ftm::MaxTotalLtfTx(0),
            "maximum total TX LTFs",
            "no advertised limit",
        ),
        (
            Ftm::MaxTotalLtfRx(0),
            "maximum total RX LTFs",
            "no advertised limit",
        ),
        (
            Ftm::MaxNumTxAntennas(Antennas::U8(0)),
            "EDCA TX antennas",
            "unavailable",
        ),
        (
            Ftm::MaxNumRxAntennas(Antennas::U8(0)),
            "EDCA RX antennas",
            "unavailable",
        ),
        (
            Ftm::MinIntervalEdca(0),
            "minimum EDCA interval",
            "unavailable",
        ),
        (
            Ftm::MinIntervalNtb(0),
            "minimum NTB interval",
            "unavailable",
        ),
        (
            Ftm::PdPreambles(0),
            "PD preambles",
            "unavailable; no fallback inferred",
        ),
        (
            Ftm::PdBandwidths(0),
            "PD bandwidths",
            "unavailable; no fallback inferred",
        ),
        (Ftm::IstaCapabilities(vec![]), "ISTA_CAPS", "unavailable"),
        (Ftm::RstaCapabilities(vec![]), "RSTA_CAPS", "unavailable"),
        (
            Ftm::RangingTypeCapabilities(vec![]),
            "TYPE_CAPS",
            "unavailable; no ranging-type support inferred",
        ),
    ] {
        if !attributes.iter().any(|a| a.kind() == sample.kind()) {
            lines.push(format!("        {name}: {absent} (attribute absent)"));
        }
    }
    lines
}

fn antenna_count(count: Antennas) -> String {
    let width = match count {
        Antennas::U8(_) => "u8 wire count, pinned emitter",
        Antennas::U32(_) => "u32 wire count, documented alternate",
        _ => "unmodeled wire count",
    };
    format!("{} ({width}; zero means unknown)", count.value())
}

fn role_lines(name: &str, attributes: &[Role]) -> Vec<String> {
    let mut lines = vec![format!("        {name} role capabilities: present")];
    for attribute in attributes {
        let text = match attribute {
            Role::NonTriggerBased => "NTB: advertised".into(),
            Role::TriggerBased => "TB: advertised".into(),
            Role::Edca => "EDCA: advertised".into(),
            Role::MaxPeersIsta(v) => {
                format!("ISTA limit: {v} peers (explicit)")
            }
            Role::MaxPeersRsta(v) => {
                format!("RSTA limit: {v} peers (explicit)")
            }
            Role::Other(value) => raw("unmodeled role capability", value),
            _ => format!("unmodeled role variant: {attribute:?}"),
        };
        lines.push(format!("          {text}"));
    }
    for (flag, name) in [
        (Role::NonTriggerBased, "NTB"),
        (Role::TriggerBased, "TB"),
        (Role::Edca, "EDCA"),
    ] {
        if !attributes.contains(&flag) {
            lines.push(format!("          {name}: not advertised"));
        }
    }
    if !attributes
        .iter()
        .any(|a| matches!(a, Role::MaxPeersIsta(_) | Role::MaxPeersRsta(_)))
    {
        lines.push("          peer limit: no advertised role-specific limit (attribute absent)".into());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmsr_rendering_distinguishes_domains_units_zeroes_and_unknowns() {
        let output = lines(&[
            Pmsr::MaxPeers(3),
            Pmsr::TypeCapabilities(vec![
                Family::Ftm(vec![
                    Ftm::Preambles(0x8000_0012),
                    Ftm::Bandwidths(0x2002),
                    Ftm::MaxBurstsExponent(0),
                    Ftm::MaxTxLtfRepetitions(0),
                    Ftm::MaxTxSpaceTimeStreams(0),
                    Ftm::MaxNumTxAntennas(Antennas::U8(0)),
                    Ftm::MinIntervalEdca(100),
                    Ftm::IstaCapabilities(vec![
                        Role::Edca,
                        Role::MaxPeersIsta(0),
                        Role::Other(DefaultNla::new(91, vec![1])),
                    ]),
                    Ftm::RangingTypeCapabilities(vec![
                        Ranging::ProximityDetection,
                        Ranging::Other(DefaultNla::new(92, vec![2])),
                    ]),
                    Ftm::Other(DefaultNla::new(90, vec![9])),
                ]),
                Family::Other(DefaultNla::new(99, vec![0xff])),
            ]),
        ])
        .join("\n");
        for expected in [
            "HT, HE, unknown-bit-31",
            "20 MHz, 320 MHz",
            "exponent: 0 (zero means one burst)",
            "TX LTF repetitions: 0",
            "RX LTF repetitions: unavailable; not zero",
            "TX antennas: 0",
            "minimum EDCA interval: 100 ms",
            "ISTA limit: 0 peers",
            "PD): advertised",
            "infrastructure: not advertised",
            "no advertised limit (attribute absent)",
            "unmodeled FTM capability: kind 90",
            "unmodeled measurement family: kind 99",
            "unmodeled role capability: kind 91",
            "unmodeled ranging-type attribute: kind 92",
        ] {
            assert!(output.contains(expected), "missing {expected}: {output}");
        }
    }

    #[test]
    fn peers_or_unknown_family_do_not_imply_ftm_capability() {
        let peers =
            lines(&[Pmsr::Other(DefaultNla::new(5, vec![1, 2]))]).join("\n");
        assert!(peers
            .contains("unmodeled request/result content (not capabilities)"));
        assert!(peers.contains("TYPE_CAPA: unavailable"));
        assert!(peers.contains("REPORT_AP_TSF: unavailable"));
        assert!(!peers.contains("FTM: advertised"));
        let unknown = lines(&[Pmsr::TypeCapabilities(vec![Family::Other(
            DefaultNla::new(99, vec![0xff]),
        )])])
        .join("\n");
        assert!(unknown.contains("FTM: not advertised in this TYPE_CAPA list"));
        assert!(unknown.contains("payload hex: ff"));
    }

    #[test]
    fn antenna_alternate_width_is_visible_without_narrowing() {
        let output = ftm_lines(&[
            Ftm::MaxNumTxAntennas(Antennas::U32(256)),
            Ftm::MaxNumRxAntennas(Antennas::U8(2)),
        ])
        .join("\n");
        assert!(output.contains(
            "TX antennas: 256 (u32 wire count, documented alternate"
        ));
        assert!(
            output.contains("RX antennas: 2 (u8 wire count, pinned emitter")
        );
    }
}
