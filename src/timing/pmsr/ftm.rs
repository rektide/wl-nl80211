// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    parse_u32, parse_u8, DecodeError, DefaultNla, Emitable, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use crate::bytes::write_u32;

use super::{
    flag, parse_nlas, Nl80211PmsrFtmRangingTypeCapabilityAttr,
    Nl80211PmsrFtmRoleCapabilityAttr,
};

const ASAP: u16 = 1;
const NON_ASAP: u16 = 2;
const REQ_LCI: u16 = 3;
const REQ_CIVICLOC: u16 = 4;
const PREAMBLES: u16 = 5;
const BANDWIDTHS: u16 = 6;
const MAX_BURSTS_EXPONENT: u16 = 7;
const MAX_FTMS_PER_BURST: u16 = 8;
const TRIGGER_BASED: u16 = 9;
const NON_TRIGGER_BASED: u16 = 10;
const SUPPORT_6GHZ: u16 = 11;
const MAX_TX_LTF_REP: u16 = 12;
const MAX_RX_LTF_REP: u16 = 13;
const MAX_TX_STS: u16 = 14;
const MAX_RX_STS: u16 = 15;
const MAX_TOTAL_LTF_TX: u16 = 16;
const MAX_TOTAL_LTF_RX: u16 = 17;
const RSTA_SUPPORT: u16 = 18;
const ISTA_CAPS: u16 = 19;
const RSTA_CAPS: u16 = 20;
// 21-23 are role-nest children, decoded only by the role schema.
const TYPE_CAPS: u16 = 24;
const CONCURRENT_ISTA_RSTA_SUPPORT: u16 = 25;
const MAX_NUM_TX_ANTENNAS: u16 = 26;
const MAX_NUM_RX_ANTENNAS: u16 = 27;
const MIN_INTERVAL_EDCA: u16 = 28;
const MIN_INTERVAL_NTB: u16 = 29;
const PD_PREAMBLES: u16 = 30;
const PD_BANDWIDTHS: u16 = 31;

/// Antenna-count wire width is part of the observation, not silently coerced.
/// The pinned emitter uses u8 (`nl80211.c:2604-2612`), while the UAPI prose
/// specifies u32 (`nl80211.h:8227-8232`). Both exact widths are accepted and
/// re-emitted unchanged. Prefer U8 to reproduce the pinned emitter; U32
/// preserves the competing documented shape without discarding a whole dump.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Nl80211PmsrFtmAntennaCount {
    U8(u8),
    U32(u32),
}

impl Nl80211PmsrFtmAntennaCount {
    /// Raw count; zero means unknown, regardless of the observed wire width.
    pub fn value(self) -> u32 {
        match self {
            Self::U8(value) => value.into(),
            Self::U32(value) => value,
        }
    }

    fn value_len(self) -> usize {
        match self {
            Self::U8(_) => 1,
            Self::U32(_) => 4,
        }
    }

    fn emit_value(self, buffer: &mut [u8]) {
        match self {
            Self::U8(value) => buffer[0] = value,
            Self::U32(value) => write_u32(buffer, value),
        }
    }

    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        match payload.len() {
            1 => Ok(Self::U8(parse_u8(payload)?)),
            4 => Ok(Self::U32(parse_u32(payload)?)),
            length => Err(format!("invalid FTM antenna count length {length}: expected emitted u8 or documented u32").into()),
        }
    }
}

/// FTM capability attributes inside measurement family 1 of PMSR TYPE_CAPA.
///
/// Scalar absence is kept distinct from explicit zero; the codec injects no
/// defaults and applies no driver-specific policy. Unknown and duplicate
/// attributes remain in their original positions in the surrounding Vec.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211PmsrFtmCapabilityAttr {
    Asap,
    NonAsap,
    RequestLci,
    RequestCivicLocation,
    /// u32 bitmap indexed by `enum nl80211_preamble`; unknown bits retained.
    Preambles(u32),
    /// u32 bitmap indexed by `enum nl80211_chan_width` (not MHz values).
    Bandwidths(u32),
    /// Absent: no advertised exponent limit. Explicit zero is a real limit
    /// (one burst). The pinned emitter includes zero but omits negative
    /// limits.
    MaxBurstsExponent(u32),
    /// Absent: no advertised FTMs-per-burst limit. The pinned emitter omits
    /// zero; this codec nevertheless preserves an explicitly received zero.
    MaxFtmsPerBurst(u32),
    TriggerBased,
    NonTriggerBased,
    Support6Ghz,
    /// Raw maximum LTF repetition encoding; zero means one LTF/no repeats.
    /// Absence is unavailable, not a fabricated zero.
    MaxTxLtfRepetitions(u32),
    /// Same zero/absence distinction for receive LTF repetitions.
    MaxRxLtfRepetitions(u32),
    /// Zero-based maximum TX space-time streams; zero means one stream.
    MaxTxSpaceTimeStreams(u32),
    /// Zero-based maximum RX space-time streams; zero means one stream.
    MaxRxSpaceTimeStreams(u32),
    /// Total TX LTF limit across repetition/stream combinations; the emitter
    /// includes it only when positive. No conversion is performed here.
    MaxTotalLtfTx(u32),
    /// Total RX LTF limit; emitted only when positive.
    MaxTotalLtfRx(u32),
    /// Legacy indication of responder-role support; emitted when any RSTA
    /// ranging mode is supported. Does not configure an AP FTM responder.
    RstaSupport,
    /// Initiator role capabilities, using their own child-number domain.
    IstaCapabilities(Vec<Nl80211PmsrFtmRoleCapabilityAttr>),
    /// Responder role capabilities, using their own child-number domain.
    RstaCapabilities(Vec<Nl80211PmsrFtmRoleCapabilityAttr>),
    /// Infrastructure/PD ranging-type capabilities, not measurement families.
    RangingTypeCapabilities(Vec<Nl80211PmsrFtmRangingTypeCapabilityAttr>),
    /// Concurrent initiator/responder operation advertised. UAPI requires
    /// RstaSupport as well; this permissive codec does not infer or add it.
    ConcurrentIstaRsta,
    /// EDCA TX antenna count; zero means unknown, absent stays absent.
    /// The emitted-u8 and documented-u32 shapes retain their observed widths.
    MaxNumTxAntennas(Nl80211PmsrFtmAntennaCount),
    /// EDCA RX antenna count; same explicit wire-width distinction.
    MaxNumRxAntennas(Nl80211PmsrFtmAntennaCount),
    /// Minimum EDCA ranging interval in milliseconds; zero means unknown.
    /// The emitter omits zero. Absence is not a zero-duration interval.
    MinIntervalEdca(u32),
    /// Minimum non-trigger-based ranging interval in milliseconds; zero is
    /// unknown and is omitted by the emitter.
    MinIntervalNtb(u32),
    /// PD-specific preamble bitmap, only meaningful with PD type support.
    /// The emitter omits zero; do not infer an infrastructure-bitmap fallback.
    PdPreambles(u32),
    /// PD-specific channel-width bitmap, only meaningful with PD support.
    PdBandwidths(u32),
    Other(DefaultNla),
}

impl Nla for Nl80211PmsrFtmCapabilityAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::Asap
            | Self::NonAsap
            | Self::RequestLci
            | Self::RequestCivicLocation
            | Self::TriggerBased
            | Self::NonTriggerBased
            | Self::Support6Ghz
            | Self::RstaSupport
            | Self::ConcurrentIstaRsta => 0,
            Self::Preambles(_)
            | Self::Bandwidths(_)
            | Self::MaxBurstsExponent(_)
            | Self::MaxFtmsPerBurst(_)
            | Self::MaxTxLtfRepetitions(_)
            | Self::MaxRxLtfRepetitions(_)
            | Self::MaxTxSpaceTimeStreams(_)
            | Self::MaxRxSpaceTimeStreams(_)
            | Self::MaxTotalLtfTx(_)
            | Self::MaxTotalLtfRx(_)
            | Self::MinIntervalEdca(_)
            | Self::MinIntervalNtb(_)
            | Self::PdPreambles(_)
            | Self::PdBandwidths(_) => 4,
            Self::MaxNumTxAntennas(v) | Self::MaxNumRxAntennas(v) => {
                v.value_len()
            }
            Self::IstaCapabilities(v) | Self::RstaCapabilities(v) => {
                v.as_slice().buffer_len()
            }
            Self::RangingTypeCapabilities(v) => v.as_slice().buffer_len(),
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Asap => ASAP,
            Self::NonAsap => NON_ASAP,
            Self::RequestLci => REQ_LCI,
            Self::RequestCivicLocation => REQ_CIVICLOC,
            Self::Preambles(_) => PREAMBLES,
            Self::Bandwidths(_) => BANDWIDTHS,
            Self::MaxBurstsExponent(_) => MAX_BURSTS_EXPONENT,
            Self::MaxFtmsPerBurst(_) => MAX_FTMS_PER_BURST,
            Self::TriggerBased => TRIGGER_BASED,
            Self::NonTriggerBased => NON_TRIGGER_BASED,
            Self::Support6Ghz => SUPPORT_6GHZ,
            Self::MaxTxLtfRepetitions(_) => MAX_TX_LTF_REP,
            Self::MaxRxLtfRepetitions(_) => MAX_RX_LTF_REP,
            Self::MaxTxSpaceTimeStreams(_) => MAX_TX_STS,
            Self::MaxRxSpaceTimeStreams(_) => MAX_RX_STS,
            Self::MaxTotalLtfTx(_) => MAX_TOTAL_LTF_TX,
            Self::MaxTotalLtfRx(_) => MAX_TOTAL_LTF_RX,
            Self::RstaSupport => RSTA_SUPPORT,
            Self::IstaCapabilities(_) => ISTA_CAPS,
            Self::RstaCapabilities(_) => RSTA_CAPS,
            Self::RangingTypeCapabilities(_) => TYPE_CAPS,
            Self::ConcurrentIstaRsta => CONCURRENT_ISTA_RSTA_SUPPORT,
            Self::MaxNumTxAntennas(_) => MAX_NUM_TX_ANTENNAS,
            Self::MaxNumRxAntennas(_) => MAX_NUM_RX_ANTENNAS,
            Self::MinIntervalEdca(_) => MIN_INTERVAL_EDCA,
            Self::MinIntervalNtb(_) => MIN_INTERVAL_NTB,
            Self::PdPreambles(_) => PD_PREAMBLES,
            Self::PdBandwidths(_) => PD_BANDWIDTHS,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::Asap
            | Self::NonAsap
            | Self::RequestLci
            | Self::RequestCivicLocation
            | Self::TriggerBased
            | Self::NonTriggerBased
            | Self::Support6Ghz
            | Self::RstaSupport
            | Self::ConcurrentIstaRsta => {}
            Self::Preambles(v)
            | Self::Bandwidths(v)
            | Self::MaxBurstsExponent(v)
            | Self::MaxFtmsPerBurst(v)
            | Self::MaxTxLtfRepetitions(v)
            | Self::MaxRxLtfRepetitions(v)
            | Self::MaxTxSpaceTimeStreams(v)
            | Self::MaxRxSpaceTimeStreams(v)
            | Self::MaxTotalLtfTx(v)
            | Self::MaxTotalLtfRx(v)
            | Self::MinIntervalEdca(v)
            | Self::MinIntervalNtb(v)
            | Self::PdPreambles(v)
            | Self::PdBandwidths(v) => write_u32(buffer, *v),
            Self::MaxNumTxAntennas(v) | Self::MaxNumRxAntennas(v) => {
                v.emit_value(buffer)
            }
            Self::IstaCapabilities(v) | Self::RstaCapabilities(v) => {
                v.as_slice().emit(buffer)
            }
            Self::RangingTypeCapabilities(v) => v.as_slice().emit(buffer),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211PmsrFtmCapabilityAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let p = buf.value();
        let scalar = || {
            parse_u32(p)
                .context(format!("invalid FTM capability {}", buf.kind()))
        };
        Ok(match buf.kind() {
            ASAP => flag(p, Self::Asap)?,
            NON_ASAP => flag(p, Self::NonAsap)?,
            REQ_LCI => flag(p, Self::RequestLci)?,
            REQ_CIVICLOC => flag(p, Self::RequestCivicLocation)?,
            PREAMBLES => Self::Preambles(scalar()?),
            BANDWIDTHS => Self::Bandwidths(scalar()?),
            MAX_BURSTS_EXPONENT => Self::MaxBurstsExponent(scalar()?),
            MAX_FTMS_PER_BURST => Self::MaxFtmsPerBurst(scalar()?),
            TRIGGER_BASED => flag(p, Self::TriggerBased)?,
            NON_TRIGGER_BASED => flag(p, Self::NonTriggerBased)?,
            SUPPORT_6GHZ => flag(p, Self::Support6Ghz)?,
            MAX_TX_LTF_REP => Self::MaxTxLtfRepetitions(scalar()?),
            MAX_RX_LTF_REP => Self::MaxRxLtfRepetitions(scalar()?),
            MAX_TX_STS => Self::MaxTxSpaceTimeStreams(scalar()?),
            MAX_RX_STS => Self::MaxRxSpaceTimeStreams(scalar()?),
            MAX_TOTAL_LTF_TX => Self::MaxTotalLtfTx(scalar()?),
            MAX_TOTAL_LTF_RX => Self::MaxTotalLtfRx(scalar()?),
            RSTA_SUPPORT => flag(p, Self::RstaSupport)?,
            ISTA_CAPS => Self::IstaCapabilities(parse_nlas(
                p,
                "invalid FTM ISTA capabilities",
            )?),
            RSTA_CAPS => Self::RstaCapabilities(parse_nlas(
                p,
                "invalid FTM RSTA capabilities",
            )?),
            TYPE_CAPS => Self::RangingTypeCapabilities(parse_nlas(
                p,
                "invalid FTM ranging-type capabilities",
            )?),
            CONCURRENT_ISTA_RSTA_SUPPORT => flag(p, Self::ConcurrentIstaRsta)?,
            MAX_NUM_TX_ANTENNAS => {
                Self::MaxNumTxAntennas(Nl80211PmsrFtmAntennaCount::parse(p)?)
            }
            MAX_NUM_RX_ANTENNAS => {
                Self::MaxNumRxAntennas(Nl80211PmsrFtmAntennaCount::parse(p)?)
            }
            MIN_INTERVAL_EDCA => Self::MinIntervalEdca(scalar()?),
            MIN_INTERVAL_NTB => Self::MinIntervalNtb(scalar()?),
            PD_PREAMBLES => Self::PdPreambles(scalar()?),
            PD_BANDWIDTHS => Self::PdBandwidths(scalar()?),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown FTM capability")?,
            ),
        })
    }
}
