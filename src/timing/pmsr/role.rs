// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    parse_u32, DecodeError, DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::bytes::write_u32;

use super::capability::{MAX_PEER_ISTA_ROLE, MAX_PEER_RSTA_ROLE};
use super::flag;

const SUPPORT_NTB: u16 = 21;
const SUPPORT_TB: u16 = 22;
const SUPPORT_EDCA: u16 = 23;
const INFRA_SUPPORT: u16 = 1;
const PD_SUPPORT: u16 = 2;

/// Attributes within FTM ISTA_CAPS/RSTA_CAPS. IDs 6/7 here are role limits
/// from the PMSR enum, NOT bandwidths/burst exponent from the FTM enum.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211PmsrFtmRoleCapabilityAttr {
    /// Non-trigger-based ranging support for this role.
    NonTriggerBased,
    /// Trigger-based ranging support for this role.
    TriggerBased,
    /// EDCA-based ranging support for this role.
    Edca,
    /// Initiator peer limit (u32). Absent: no advertised role-specific limit;
    /// explicit zero is retained. The pinned emitter omits zero limits.
    MaxPeersIsta(u32),
    /// Responder peer limit (u32), with the same absence/zero distinction.
    MaxPeersRsta(u32),
    Other(DefaultNla),
}

impl Nla for Nl80211PmsrFtmRoleCapabilityAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::NonTriggerBased | Self::TriggerBased | Self::Edca => 0,
            Self::MaxPeersIsta(_) | Self::MaxPeersRsta(_) => 4,
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::NonTriggerBased => SUPPORT_NTB,
            Self::TriggerBased => SUPPORT_TB,
            Self::Edca => SUPPORT_EDCA,
            Self::MaxPeersIsta(_) => MAX_PEER_ISTA_ROLE,
            Self::MaxPeersRsta(_) => MAX_PEER_RSTA_ROLE,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::NonTriggerBased | Self::TriggerBased | Self::Edca => {}
            Self::MaxPeersIsta(v) | Self::MaxPeersRsta(v) => {
                write_u32(buffer, *v)
            }
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211PmsrFtmRoleCapabilityAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind() {
            SUPPORT_NTB => flag(p, Self::NonTriggerBased)?,
            SUPPORT_TB => flag(p, Self::TriggerBased)?,
            SUPPORT_EDCA => flag(p, Self::Edca)?,
            MAX_PEER_ISTA_ROLE => Self::MaxPeersIsta(
                parse_u32(p).context("invalid PMSR ISTA role limit")?,
            ),
            MAX_PEER_RSTA_ROLE => Self::MaxPeersRsta(
                parse_u32(p).context("invalid PMSR RSTA role limit")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown PMSR role capability")?,
            ),
        })
    }
}

/// FTM TYPE_CAPS children. These advertise ranging request types, distinct
/// from the measurement-family index in outer PMSR TYPE_CAPA.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211PmsrFtmRangingTypeCapabilityAttr {
    /// Infrastructure ranging (STA/AP), advertised explicitly.
    Infrastructure,
    /// Peer-to-peer proximity detection (PD) ranging, not an implemented
    /// protocol engine or a guarantee that any particular peer supports it.
    ProximityDetection,
    Other(DefaultNla),
}

impl Nla for Nl80211PmsrFtmRangingTypeCapabilityAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::Infrastructure | Self::ProximityDetection => 0,
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Infrastructure => INFRA_SUPPORT,
            Self::ProximityDetection => PD_SUPPORT,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::Infrastructure | Self::ProximityDetection => {}
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211PmsrFtmRangingTypeCapabilityAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(match buf.kind() {
            INFRA_SUPPORT => flag(buf.value(), Self::Infrastructure)?,
            PD_SUPPORT => flag(buf.value(), Self::ProximityDetection)?,
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown FTM ranging type capability")?,
            ),
        })
    }
}
