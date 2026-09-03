// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    parse_u16, parse_u32, parse_u8, DecodeError, DefaultNla, Emitable,
    ErrorContext, Nla, NlaBuffer, Parseable,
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
            Self::Phy(_) => PHY,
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

/// Typed view over the nested children of `NL80211_ATTR_NAN_CAPABILITIES`
/// (344), the capability list `nl80211_put_nan_capa()` appends to split
/// wiphy dumps (net/wireless/nl80211.c:3012-3042, torvalds 66498c75b4f8;
/// `enum nl80211_nan_capabilities`, include/uapi/linux/nl80211.h:9026-9076).
///
/// The construction site pins the shape: the two flag children appear only
/// when the corresponding wiphy bit is set, the four scalar children are
/// emitted unconditionally in kind order, and the PHY nest (kind 7, nested
/// without `NLA_F_NESTED`, net/wireless/nl80211.c:2968) is emitted only
/// when the wiphy allows `NL80211_IFTYPE_NAN_DATA`.
///
/// Pure ABI decoding: field values stay raw bit patterns, no Wi-Fi Aware
/// semantics are interpreted.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanCapabilities {
    /// Flag child `CONFIGURABLE_SYNC` (1); absent on the wire means `false`.
    pub configurable_sync: bool,
    /// Flag child `USERSPACE_DE` (2); absent on the wire means `false`.
    pub userspace_de: bool,
    /// Scalar child `OP_MODE` (3), raw Wi-Fi Aware operation mode field.
    pub operation_mode: u8,
    /// Scalar child `NUM_ANTENNAS` (4). The UAPI doc splits this byte into
    /// TX and RX nibbles (include/uapi/linux/nl80211.h:9046-9050) while the
    /// NAN-channel validator reads its low bits as the maximum RX NSS
    /// (net/wireless/nl80211.c:17390); the raw byte is kept either way.
    pub number_of_antennas: u8,
    /// Scalar child `MAX_CHANNEL_SWITCH_TIME` (5), in microseconds.
    pub max_channel_switch_time: u16,
    /// Scalar child `CAPABILITIES` (6), raw device capability field.
    pub device_capabilities: u8,
    /// Nested child `PHY` (7); `None` when the wiphy has no NAN data PHY.
    pub phy: Option<Nl80211NanPhyCapabilities>,
    /// Unknown or future children, kept in their original order.
    pub other: Vec<Nl80211NanCapabilitiesAttr>,
}

/// Typed view over the nested children of the NAN PHY capability list that
/// `nl80211_put_nan_phy_cap()` emits (net/wireless/nl80211.c:2950-3009,
/// torvalds 66498c75b4f8; `enum nl80211_nan_phy_cap_attr`,
/// include/uapi/linux/nl80211.h:4598-4635).
///
/// The HT group is mandatory at the construction site (`WARN_ON` at
/// net/wireless/nl80211.c:2965-2967); the VHT and HE groups are emitted
/// only when supported. The fixed-width blobs encode the struct widths the
/// kernel copies onto the wire (`struct cfg80211_nan_phy_cap`,
/// include/net/cfg80211.h:374-392).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanPhyCapabilities {
    /// `HT_MCS_SET` (1), the 16-byte HT MCS mask.
    pub ht_mcs_set: [u8; 16],
    /// `HT_CAPA` (2), HT capability bits.
    pub ht_capabilities: u16,
    /// `HT_AMPDU_FACTOR` (3), A-MPDU length exponent.
    pub ht_ampdu_factor: u8,
    /// `HT_AMPDU_DENSITY` (4), A-MPDU spacing exponent.
    pub ht_ampdu_density: u8,
    /// `VHT_MCS_SET` (5), the 8-byte VHT MCS mask; absent when unsupported.
    pub vht_mcs_set: Option<[u8; 8]>,
    /// `VHT_CAPA` (6), VHT capability bits; absent when unsupported.
    pub vht_capabilities: Option<u32>,
    /// `HE_MAC` (7), the 6-byte HE MAC capability information; absent when
    /// unsupported.
    pub he_mac: Option<[u8; 6]>,
    /// `HE_PHY` (8), the 11-byte HE PHY capability information; absent when
    /// unsupported.
    pub he_phy: Option<[u8; 11]>,
    /// `HE_MCS_SET` (9), the 12-byte HE TX/RX MCS NSS set; absent when
    /// unsupported.
    pub he_mcs_set: Option<[u8; 12]>,
    /// `HE_PPE` (10), the 25-byte PPE threshold configuration; absent when
    /// unsupported.
    pub he_ppe: Option<[u8; 25]>,
    /// Unknown or future children, kept in their original order.
    pub other: Vec<Nl80211NanPhyCapabilitiesAttr>,
}

impl Nl80211NanCapabilities {
    /// Decodes parsed capability children into the typed view.
    ///
    /// Duplicated known children resolve last-wins; the pinned kernel never
    /// repeats a child, so rejecting duplicates would be a possible future
    /// strictness check rather than current behavior. Errors are limited to
    /// structurally invalid input: an unconditional scalar child missing, or
    /// a PHY nest that is itself invalid.
    pub fn parse(
        attrs: &[Nl80211NanCapabilitiesAttr],
    ) -> Result<Self, DecodeError> {
        let mut view = Self {
            configurable_sync: false,
            userspace_de: false,
            operation_mode: 0,
            number_of_antennas: 0,
            max_channel_switch_time: 0,
            device_capabilities: 0,
            phy: None,
            other: Vec::new(),
        };
        let (mut op_mode, mut antennas, mut switch_time, mut dev_caps) =
            (None, None, None, None);
        for attr in attrs {
            match attr {
                Nl80211NanCapabilitiesAttr::ConfigurableSync => {
                    view.configurable_sync = true;
                }
                Nl80211NanCapabilitiesAttr::UserspaceDe => {
                    view.userspace_de = true;
                }
                Nl80211NanCapabilitiesAttr::OperationMode(v) => {
                    op_mode = Some(*v);
                }
                Nl80211NanCapabilitiesAttr::NumberOfAntennas(v) => {
                    antennas = Some(*v);
                }
                Nl80211NanCapabilitiesAttr::MaxChannelSwitchTime(v) => {
                    switch_time = Some(*v);
                }
                Nl80211NanCapabilitiesAttr::DeviceCapabilities(v) => {
                    dev_caps = Some(*v);
                }
                Nl80211NanCapabilitiesAttr::Phy(children) => {
                    view.phy =
                        Some(Nl80211NanPhyCapabilities::parse(children)?);
                }
                Nl80211NanCapabilitiesAttr::Other(_) => {
                    view.other.push(attr.clone());
                }
            }
        }
        view.operation_mode =
            op_mode.ok_or_else(|| missing_child("capabilities", "OP_MODE"))?;
        view.number_of_antennas = antennas
            .ok_or_else(|| missing_child("capabilities", "NUM_ANTENNAS"))?;
        view.max_channel_switch_time = switch_time.ok_or_else(|| {
            missing_child("capabilities", "MAX_CHANNEL_SWITCH_TIME")
        })?;
        view.device_capabilities = dev_caps
            .ok_or_else(|| missing_child("capabilities", "CAPABILITIES"))?;
        Ok(view)
    }

    /// Re-encodes the view as capability children.
    ///
    /// Emission mirrors `nl80211_put_nan_capa()`: flags only when set,
    /// unconditional scalars in kind order, the PHY nest when present, then
    /// unknown children in their original order. Kernel-shaped input
    /// round-trips byte-for-byte.
    pub fn to_attrs(&self) -> Vec<Nl80211NanCapabilitiesAttr> {
        let mut attrs = Vec::new();
        if self.configurable_sync {
            attrs.push(Nl80211NanCapabilitiesAttr::ConfigurableSync);
        }
        if self.userspace_de {
            attrs.push(Nl80211NanCapabilitiesAttr::UserspaceDe);
        }
        attrs.push(Nl80211NanCapabilitiesAttr::OperationMode(
            self.operation_mode,
        ));
        attrs.push(Nl80211NanCapabilitiesAttr::NumberOfAntennas(
            self.number_of_antennas,
        ));
        attrs.push(Nl80211NanCapabilitiesAttr::MaxChannelSwitchTime(
            self.max_channel_switch_time,
        ));
        attrs.push(Nl80211NanCapabilitiesAttr::DeviceCapabilities(
            self.device_capabilities,
        ));
        if let Some(phy) = &self.phy {
            attrs.push(Nl80211NanCapabilitiesAttr::Phy(phy.to_attrs()));
        }
        attrs.extend(self.other.iter().cloned());
        attrs
    }
}

impl Nl80211NanPhyCapabilities {
    /// Decodes parsed PHY capability children into the typed view.
    ///
    /// Same duplicate and error policy as
    /// [`Nl80211NanCapabilities::parse`]: last-wins, errors only for
    /// structurally invalid input (a mandatory HT group child missing, or a
    /// fixed-width child with the wrong payload length).
    pub fn parse(
        attrs: &[Nl80211NanPhyCapabilitiesAttr],
    ) -> Result<Self, DecodeError> {
        let mut view = Self {
            ht_mcs_set: [0; 16],
            ht_capabilities: 0,
            ht_ampdu_factor: 0,
            ht_ampdu_density: 0,
            vht_mcs_set: None,
            vht_capabilities: None,
            he_mac: None,
            he_phy: None,
            he_mcs_set: None,
            he_ppe: None,
            other: Vec::new(),
        };
        let (mut mcs_set, mut capa, mut factor, mut density) =
            (None, None, None, None);
        for attr in attrs {
            match attr {
                Nl80211NanPhyCapabilitiesAttr::HtMcsSet(v) => {
                    mcs_set = Some(*v);
                }
                Nl80211NanPhyCapabilitiesAttr::HtCapabilities(v) => {
                    capa = Some(*v);
                }
                Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(v) => {
                    factor = Some(*v);
                }
                Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(v) => {
                    density = Some(*v);
                }
                Nl80211NanPhyCapabilitiesAttr::VhtMcsSet(v) => {
                    view.vht_mcs_set = Some(*v);
                }
                Nl80211NanPhyCapabilitiesAttr::VhtCapabilities(v) => {
                    view.vht_capabilities = Some(*v);
                }
                Nl80211NanPhyCapabilitiesAttr::HeMac(v) => {
                    view.he_mac = Some(exact(v, "NAN HE MAC capabilities")?);
                }
                Nl80211NanPhyCapabilitiesAttr::HePhy(v) => {
                    view.he_phy = Some(exact(v, "NAN HE PHY capabilities")?);
                }
                Nl80211NanPhyCapabilitiesAttr::HeMcsSet(v) => {
                    view.he_mcs_set = Some(exact(v, "NAN HE MCS set")?);
                }
                Nl80211NanPhyCapabilitiesAttr::HePpe(v) => {
                    view.he_ppe = Some(exact(v, "NAN HE PPE thresholds")?);
                }
                Nl80211NanPhyCapabilitiesAttr::Other(_) => {
                    view.other.push(attr.clone());
                }
            }
        }
        view.ht_mcs_set = mcs_set
            .ok_or_else(|| missing_child("PHY capabilities", "HT_MCS_SET"))?;
        view.ht_capabilities =
            capa.ok_or_else(|| missing_child("PHY capabilities", "HT_CAPA"))?;
        view.ht_ampdu_factor = factor.ok_or_else(|| {
            missing_child("PHY capabilities", "HT_AMPDU_FACTOR")
        })?;
        view.ht_ampdu_density = density.ok_or_else(|| {
            missing_child("PHY capabilities", "HT_AMPDU_DENSITY")
        })?;
        Ok(view)
    }

    /// Re-encodes the view as PHY capability children.
    ///
    /// Emission mirrors `nl80211_put_nan_phy_cap()`: the mandatory HT group
    /// in kind order, then the VHT and HE groups when present, then unknown
    /// children in their original order. Kernel-shaped input round-trips
    /// byte-for-byte.
    pub fn to_attrs(&self) -> Vec<Nl80211NanPhyCapabilitiesAttr> {
        let mut attrs = vec![
            Nl80211NanPhyCapabilitiesAttr::HtMcsSet(self.ht_mcs_set),
            Nl80211NanPhyCapabilitiesAttr::HtCapabilities(self.ht_capabilities),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduFactor(self.ht_ampdu_factor),
            Nl80211NanPhyCapabilitiesAttr::HtAmpduDensity(
                self.ht_ampdu_density,
            ),
        ];
        if let Some(v) = self.vht_mcs_set {
            attrs.push(Nl80211NanPhyCapabilitiesAttr::VhtMcsSet(v));
        }
        if let Some(v) = self.vht_capabilities {
            attrs.push(Nl80211NanPhyCapabilitiesAttr::VhtCapabilities(v));
        }
        if let Some(v) = self.he_mac {
            attrs.push(Nl80211NanPhyCapabilitiesAttr::HeMac(v.to_vec()));
        }
        if let Some(v) = self.he_phy {
            attrs.push(Nl80211NanPhyCapabilitiesAttr::HePhy(v.to_vec()));
        }
        if let Some(v) = self.he_mcs_set {
            attrs.push(Nl80211NanPhyCapabilitiesAttr::HeMcsSet(v.to_vec()));
        }
        if let Some(v) = self.he_ppe {
            attrs.push(Nl80211NanPhyCapabilitiesAttr::HePpe(v.to_vec()));
        }
        attrs.extend(self.other.iter().cloned());
        attrs
    }
}

fn missing_child(list: &str, name: &str) -> DecodeError {
    format!("Invalid NAN {list}: missing required {name} child").into()
}
