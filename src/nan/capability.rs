// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    parse_u16, parse_u32, parse_u8, DecodeError, DefaultNla, Emitable,
    ErrorContext, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::bytes::{write_u16, write_u32};

use super::{exact, parse_nlas};

const CONFIGURABLE_SYNC: u16 = 1;
const USERSPACE_DE: u16 = 2;
const OP_MODE: u16 = 3;
const NUM_ANTENNAS: u16 = 4;
const MAX_CHANNEL_SWITCH_TIME: u16 = 5;
const CAPABILITIES: u16 = 6;
const PHY: u16 = 7;

/// Nested attributes in `NL80211_ATTR_NAN_CAPABILITIES`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanCapabilitiesAttr {
    ConfigurableSync,
    UserspaceDe,
    /// Raw Wi-Fi Aware Operation Mode field, including future bits.
    OperationMode(u8),
    NumberOfAntennas(u8),
    MaxChannelSwitchTime(u16),
    /// Raw Wi-Fi Aware device capability field, including future bits.
    DeviceCapabilities(u8),
    Phy(Vec<Nl80211NanPhyCapabilitiesAttr>),
    Other(DefaultNla),
}

impl Nla for Nl80211NanCapabilitiesAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::ConfigurableSync | Self::UserspaceDe => 0,
            Self::OperationMode(_)
            | Self::NumberOfAntennas(_)
            | Self::DeviceCapabilities(_) => 1,
            Self::MaxChannelSwitchTime(_) => 2,
            Self::Phy(v) => v.as_slice().buffer_len(),
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::ConfigurableSync => CONFIGURABLE_SYNC,
            Self::UserspaceDe => USERSPACE_DE,
            Self::OperationMode(_) => OP_MODE,
            Self::NumberOfAntennas(_) => NUM_ANTENNAS,
            Self::MaxChannelSwitchTime(_) => MAX_CHANNEL_SWITCH_TIME,
            Self::DeviceCapabilities(_) => CAPABILITIES,
            Self::Phy(_) => PHY | NLA_F_NESTED,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::ConfigurableSync | Self::UserspaceDe => {}
            Self::OperationMode(v)
            | Self::NumberOfAntennas(v)
            | Self::DeviceCapabilities(v) => buffer[0] = *v,
            Self::MaxChannelSwitchTime(v) => write_u16(buffer, *v),
            Self::Phy(v) => v.as_slice().emit(buffer),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanCapabilitiesAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind() {
            CONFIGURABLE_SYNC => Self::ConfigurableSync,
            USERSPACE_DE => Self::UserspaceDe,
            OP_MODE => Self::OperationMode(
                parse_u8(p).context("invalid NAN operation mode")?,
            ),
            NUM_ANTENNAS => Self::NumberOfAntennas(
                parse_u8(p).context("invalid NAN antenna count")?,
            ),
            MAX_CHANNEL_SWITCH_TIME => Self::MaxChannelSwitchTime(
                parse_u16(p)
                    .context("invalid NAN maximum channel switch time")?,
            ),
            CAPABILITIES => Self::DeviceCapabilities(
                parse_u8(p).context("invalid NAN device capabilities")?,
            ),
            PHY => Self::Phy(parse_nlas(p, "invalid NAN PHY capabilities")?),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN capability")?,
            ),
        })
    }
}

const HT_MCS_SET: u16 = 1;
const HT_CAPA: u16 = 2;
const HT_AMPDU_FACTOR: u16 = 3;
const HT_AMPDU_DENSITY: u16 = 4;
const VHT_MCS_SET: u16 = 5;
const VHT_CAPA: u16 = 6;
const HE_MAC: u16 = 7;
const HE_PHY: u16 = 8;
const HE_MCS_SET: u16 = 9;
const HE_PPE: u16 = 10;

/// Band-agnostic NAN data-path PHY capabilities.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanPhyCapabilitiesAttr {
    HtMcsSet([u8; 16]),
    HtCapabilities(u16),
    HtAmpduFactor(u8),
    HtAmpduDensity(u8),
    VhtMcsSet([u8; 8]),
    VhtCapabilities(u32),
    HeMac(Vec<u8>),
    HePhy(Vec<u8>),
    HeMcsSet(Vec<u8>),
    HePpe(Vec<u8>),
    Other(DefaultNla),
}

impl Nla for Nl80211NanPhyCapabilitiesAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::HtMcsSet(_) => 16,
            Self::HtCapabilities(_) => 2,
            Self::HtAmpduFactor(_) | Self::HtAmpduDensity(_) => 1,
            Self::VhtMcsSet(_) => 8,
            Self::VhtCapabilities(_) => 4,
            Self::HeMac(v)
            | Self::HePhy(v)
            | Self::HeMcsSet(v)
            | Self::HePpe(v) => v.len(),
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::HtMcsSet(_) => HT_MCS_SET,
            Self::HtCapabilities(_) => HT_CAPA,
            Self::HtAmpduFactor(_) => HT_AMPDU_FACTOR,
            Self::HtAmpduDensity(_) => HT_AMPDU_DENSITY,
            Self::VhtMcsSet(_) => VHT_MCS_SET,
            Self::VhtCapabilities(_) => VHT_CAPA,
            Self::HeMac(_) => HE_MAC,
            Self::HePhy(_) => HE_PHY,
            Self::HeMcsSet(_) => HE_MCS_SET,
            Self::HePpe(_) => HE_PPE,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::HtMcsSet(v) => buffer.copy_from_slice(v),
            Self::HtCapabilities(v) => write_u16(buffer, *v),
            Self::HtAmpduFactor(v) | Self::HtAmpduDensity(v) => buffer[0] = *v,
            Self::VhtMcsSet(v) => buffer.copy_from_slice(v),
            Self::VhtCapabilities(v) => write_u32(buffer, *v),
            Self::HeMac(v)
            | Self::HePhy(v)
            | Self::HeMcsSet(v)
            | Self::HePpe(v) => buffer.copy_from_slice(v),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanPhyCapabilitiesAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind() {
            HT_MCS_SET => Self::HtMcsSet(exact(p, "NAN HT MCS set")?),
            HT_CAPA => Self::HtCapabilities(
                parse_u16(p).context("invalid NAN HT capabilities")?,
            ),
            HT_AMPDU_FACTOR => Self::HtAmpduFactor(
                parse_u8(p).context("invalid NAN HT A-MPDU factor")?,
            ),
            HT_AMPDU_DENSITY => Self::HtAmpduDensity(
                parse_u8(p).context("invalid NAN HT A-MPDU density")?,
            ),
            VHT_MCS_SET => Self::VhtMcsSet(exact(p, "NAN VHT MCS set")?),
            VHT_CAPA => Self::VhtCapabilities(
                parse_u32(p).context("invalid NAN VHT capabilities")?,
            ),
            HE_MAC => Self::HeMac(p.to_vec()),
            HE_PHY => Self::HePhy(p.to_vec()),
            HE_MCS_SET => Self::HeMcsSet(p.to_vec()),
            HE_PPE => Self::HePpe(p.to_vec()),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN PHY capability")?,
            ),
        })
    }
}
