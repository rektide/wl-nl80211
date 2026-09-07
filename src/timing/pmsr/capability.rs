// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    parse_u32, DecodeError, DefaultNla, Emitable, ErrorContext, Nla, NlaBuffer,
    Parseable,
};

use crate::bytes::write_u32;

use super::{flag, parse_nlas, Nl80211PmsrFtmCapabilityAttr};

const MAX_PEERS: u16 = 1;
const REPORT_AP_TSF: u16 = 2;
const RANDOMIZE_MAC_ADDR: u16 = 3;
const TYPE_CAPA: u16 = 4;
// PEERS (5) intentionally remains Other: it contains request/result data,
// not capabilities. Do not decode its children using a capability schema.
pub(super) const MAX_PEER_ISTA_ROLE: u16 = 6;
pub(super) const MAX_PEER_RSTA_ROLE: u16 = 7;
const FTM: u16 = 1;

/// Children of the shared `NL80211_ATTR_PEER_MEASUREMENTS` envelope.
///
/// Only capability fields are typed in this slice. `PEERS` (5), including its
/// requests/results, remains [`Self::Other`]. Presence of this envelope alone
/// is therefore not a capability or measurement-support verdict.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211PmsrAttr {
    /// Maximum peers in a single measurement request, not timestamp-control
    /// peers. The capability emitter always supplies this u32, even if zero.
    MaxPeers(u32),
    /// Connected AP TSF can be requested in measurement results.
    ReportApTsf,
    /// MAC address randomization is advertised for measurement requests.
    RandomizeMacAddr,
    /// Capability nests indexed by measurement family. FTM is family 1;
    /// unknown families remain raw rather than being decoded as FTM.
    TypeCapabilities(Vec<Nl80211PmsrTypeCapabilities>),
    /// UAPI role-limit ID. The pinned emitter puts it inside ISTA_CAPS, not
    /// at this envelope level. Absence means no role-specific advertised
    /// limit.
    MaxPeersIsta(u32),
    /// UAPI role-limit ID. The pinned emitter puts it inside RSTA_CAPS, not
    /// at this envelope level. Absence means no role-specific advertised
    /// limit.
    MaxPeersRsta(u32),
    Other(DefaultNla),
}

impl Nla for Nl80211PmsrAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::MaxPeers(_)
            | Self::MaxPeersIsta(_)
            | Self::MaxPeersRsta(_) => 4,
            Self::ReportApTsf | Self::RandomizeMacAddr => 0,
            Self::TypeCapabilities(v) => v.as_slice().buffer_len(),
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::MaxPeers(_) => MAX_PEERS,
            Self::ReportApTsf => REPORT_AP_TSF,
            Self::RandomizeMacAddr => RANDOMIZE_MAC_ADDR,
            Self::TypeCapabilities(_) => TYPE_CAPA,
            Self::MaxPeersIsta(_) => MAX_PEER_ISTA_ROLE,
            Self::MaxPeersRsta(_) => MAX_PEER_RSTA_ROLE,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::MaxPeers(v)
            | Self::MaxPeersIsta(v)
            | Self::MaxPeersRsta(v) => write_u32(buffer, *v),
            Self::ReportApTsf | Self::RandomizeMacAddr => {}
            Self::TypeCapabilities(v) => v.as_slice().emit(buffer),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211PmsrAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind() {
            MAX_PEERS => {
                Self::MaxPeers(parse_u32(p).context("invalid PMSR MAX_PEERS")?)
            }
            REPORT_AP_TSF => flag(p, Self::ReportApTsf)?,
            RANDOMIZE_MAC_ADDR => flag(p, Self::RandomizeMacAddr)?,
            TYPE_CAPA => {
                Self::TypeCapabilities(parse_nlas(p, "invalid PMSR TYPE_CAPA")?)
            }
            MAX_PEER_ISTA_ROLE => Self::MaxPeersIsta(
                parse_u32(p).context("invalid PMSR ISTA limit")?,
            ),
            MAX_PEER_RSTA_ROLE => Self::MaxPeersRsta(
                parse_u32(p).context("invalid PMSR RSTA limit")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown PMSR attribute")?,
            ),
        })
    }
}

/// Measurement-family entries within PMSR `TYPE_CAPA`, not request types.
/// Proximity detection is an FTM ranging type, not a second family here.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211PmsrTypeCapabilities {
    Ftm(Vec<Nl80211PmsrFtmCapabilityAttr>),
    Other(DefaultNla),
}

impl Nla for Nl80211PmsrTypeCapabilities {
    fn value_len(&self) -> usize {
        match self {
            Self::Ftm(v) => v.as_slice().buffer_len(),
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Ftm(_) => FTM,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::Ftm(v) => v.as_slice().emit(buffer),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211PmsrTypeCapabilities
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(match buf.kind() {
            FTM => Self::Ftm(parse_nlas(
                buf.value(),
                "invalid PMSR FTM capabilities",
            )?),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown PMSR family")?,
            ),
        })
    }
}
