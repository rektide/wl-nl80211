// SPDX-License-Identifier: MIT

// Most documentation comments are copied and modified from linux kernel
// include/uapi/linux/nl80211.h which is holding these license disclaimer:
/*
 * 802.11 netlink interface public header
 *
 * Copyright 2006-2010 Johannes Berg <johannes@sipsolutions.net>
 * Copyright 2008 Michael Wu <flamingice@sourmilk.net>
 * Copyright 2008 Luis Carlos Cobo <luisca@cozybit.com>
 * Copyright 2008 Michael Buesch <m@bues.ch>
 * Copyright 2008, 2009 Luis R. Rodriguez <lrodriguez@atheros.com>
 * Copyright 2015-2017	Intel Deutschland GmbH
 * Copyright (C) 2018-2024 Intel Corporation
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */

use netlink_packet_core::{
    parse_u16, parse_u32, parse_u8, DecodeError, DefaultNla, ErrorContext,
    Nla, NlaBuffer, NlasIterator, Parseable, Emitable, NLA_F_NESTED,
};

use crate::bytes::{write_u16, write_u32};

// enum nl80211_nan_capabilities.
pub(crate) const NL80211_NAN_CAPA_CONFIGURABLE_SYNC: u16 = 0;pub(crate) const NL80211_NAN_CAPA_USERSPACE_DE: u16 = 1;
pub(crate) const NL80211_NAN_CAPA_OP_MODE: u16 = 2;
pub(crate) const NL80211_NAN_CAPA_NUM_ANTENNAS: u16 = 3;
pub(crate) const NL80211_NAN_CAPA_MAX_CHANNEL_SWITCH_TIME: u16 = 4;
pub(crate) const NL80211_NAN_CAPA_CAPABILITIES: u16 = 5;
pub(crate) const NL80211_NAN_CAPA_PHY: u16 = 6;

// enum nl80211_nan_phy_cap_attr.
const NL80211_NAN_PHY_CAP_ATTR_HT_MCS_SET: u16 = 0;
const NL80211_NAN_PHY_CAP_ATTR_HT_CAPA: u16 = 1;
const NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_FACTOR: u16 = 2;
const NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_DENSITY: u16 = 3;
const NL80211_NAN_PHY_CAP_ATTR_VHT_MCS_SET: u16 = 4;
const NL80211_NAN_PHY_CAP_ATTR_VHT_CAPA: u16 = 5;
const NL80211_NAN_PHY_CAP_ATTR_HE_MAC: u16 = 6;
const NL80211_NAN_PHY_CAP_ATTR_HE_PHY: u16 = 7;
const NL80211_NAN_PHY_CAP_ATTR_HE_MCS_SET: u16 = 8;
const NL80211_NAN_PHY_CAP_ATTR_HE_PPE: u16 = 9;

// Child attribute of `NL80211_NAN_CAPA_PHY` (enum nl80211_nan_phy_cap_attr).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Nl80211NanPhyCapNla {
    HtMcsSet(Vec<u8>),
    HtCapa(u16),
    HtAmpduFactor(u8),
    HtAmpduDensity(u8),
    VhtMcsSet(Vec<u8>),
    VhtCapa(u32),
    HeMacCapa(Vec<u8>),
    HePhyCapa(Vec<u8>),
    HeMcsSet(Vec<u8>),
    HePpeThresholds(Vec<u8>),
    Other(DefaultNla),
}

impl Nla for Nl80211NanPhyCapNla {
    fn value_len(&self) -> usize {
        match self {
            Self::HtMcsSet(v)
            | Self::VhtMcsSet(v)
            | Self::HeMacCapa(v)
            | Self::HePhyCapa(v)
            | Self::HeMcsSet(v)
            | Self::HePpeThresholds(v) => v.len(),
            Self::HtCapa(_) => 2,
            Self::VhtCapa(_) => 4,
            Self::HtAmpduFactor(_)
            | Self::HtAmpduDensity(_) => 1,
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::HtMcsSet(_) => NL80211_NAN_PHY_CAP_ATTR_HT_MCS_SET,
            Self::HtCapa(_) => NL80211_NAN_PHY_CAP_ATTR_HT_CAPA,
            Self::HtAmpduFactor(_) => {
                NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_FACTOR
            }
            Self::HtAmpduDensity(_) => {
                NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_DENSITY
            }
            Self::VhtMcsSet(_) => NL80211_NAN_PHY_CAP_ATTR_VHT_MCS_SET,
            Self::VhtCapa(_) => NL80211_NAN_PHY_CAP_ATTR_VHT_CAPA,
            Self::HeMacCapa(_) => NL80211_NAN_PHY_CAP_ATTR_HE_MAC,
            Self::HePhyCapa(_) => NL80211_NAN_PHY_CAP_ATTR_HE_PHY,
            Self::HeMcsSet(_) => NL80211_NAN_PHY_CAP_ATTR_HE_MCS_SET,
            Self::HePpeThresholds(_) => NL80211_NAN_PHY_CAP_ATTR_HE_PPE,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::HtMcsSet(v)
            | Self::VhtMcsSet(v)
            | Self::HeMacCapa(v)
            | Self::HePhyCapa(v)
            | Self::HeMcsSet(v)
            | Self::HePpeThresholds(v) => {
                buffer[..v.len()].copy_from_slice(v)
            }
            Self::HtCapa(d) => write_u16(buffer, *d),
            Self::VhtCapa(d) => write_u32(buffer, *d),
            Self::HtAmpduFactor(d) | Self::HtAmpduDensity(d) => {
                buffer[0] = *d
            }
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanPhyCapNla
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NL80211_NAN_PHY_CAP_ATTR_HT_MCS_SET => {
                Self::HtMcsSet(payload.to_vec())
            }
            NL80211_NAN_PHY_CAP_ATTR_HT_CAPA => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_PHY_CAP_ATTR_HT_CAPA value \
                     {payload:?}"
                );
                Self::HtCapa(parse_u16(payload).context(err_msg)?)
            }
            NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_FACTOR => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_FACTOR \
                     value {payload:?}"
                );
                Self::HtAmpduFactor(parse_u8(payload).context(err_msg)?)
            }
            NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_DENSITY => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_DENSITY \
                     value {payload:?}"
                );
                Self::HtAmpduDensity(parse_u8(payload).context(err_msg)?)
            }
            NL80211_NAN_PHY_CAP_ATTR_VHT_MCS_SET => {
                Self::VhtMcsSet(payload.to_vec())
            }
            NL80211_NAN_PHY_CAP_ATTR_VHT_CAPA => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_PHY_CAP_ATTR_VHT_CAPA value \
                     {payload:?}"
                );
                Self::VhtCapa(parse_u32(payload).context(err_msg)?)
            }
            NL80211_NAN_PHY_CAP_ATTR_HE_MAC => {
                Self::HeMacCapa(payload.to_vec())
            }
            NL80211_NAN_PHY_CAP_ATTR_HE_PHY => {
                Self::HePhyCapa(payload.to_vec())
            }
            NL80211_NAN_PHY_CAP_ATTR_HE_MCS_SET => {
                Self::HeMcsSet(payload.to_vec())
            }
            NL80211_NAN_PHY_CAP_ATTR_HE_PPE => {
                Self::HePpeThresholds(payload.to_vec())
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

/// Band-agnostic PHY capabilities for the NAN data path, carried in the
/// nested `NL80211_NAN_CAPA_PHY` attribute of
/// [`Nl80211NanCapabilities`](crate::Nl80211NanCapabilities).
///
/// HT is mandatory for NAN; the VHT and HE groups are present only when the
/// device supports them. Byte-array fields keep their IEEE 802.11
/// capability-element layout (e.g. `he_mac_capa` holds the HE MAC
/// capabilities `mac_cap_info` octets).
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanPhyCapabilities {
    /// `NL80211_NAN_PHY_CAP_ATTR_HT_MCS_SET`: the HT MCS set
    /// (`struct ieee80211_mcs_info`, 16 octets).
    pub ht_mcs_set: Option<Vec<u8>>,
    /// `NL80211_NAN_PHY_CAP_ATTR_HT_CAPA`: HT capabilities (u16), as in the
    /// HT capabilities information element.
    pub ht_capa: Option<u16>,
    /// `NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_FACTOR`: maximum A-MPDU length
    /// factor (u8).
    pub ht_ampdu_factor: Option<u8>,
    /// `NL80211_NAN_PHY_CAP_ATTR_HT_AMPDU_DENSITY`: minimum A-MPDU spacing
    /// (u8).
    pub ht_ampdu_density: Option<u8>,
    /// `NL80211_NAN_PHY_CAP_ATTR_VHT_MCS_SET`: the VHT MCS set (rx/tx MCS
    /// maps and highest supported rates).
    pub vht_mcs_set: Option<Vec<u8>>,
    /// `NL80211_NAN_PHY_CAP_ATTR_VHT_CAPA`: VHT capabilities (u32).
    pub vht_capa: Option<u32>,
    /// `NL80211_NAN_PHY_CAP_ATTR_HE_MAC`: HE MAC capabilities byte array.
    pub he_mac_capa: Option<Vec<u8>>,
    /// `NL80211_NAN_PHY_CAP_ATTR_HE_PHY`: HE PHY capabilities byte array.
    pub he_phy_capa: Option<Vec<u8>>,
    /// `NL80211_NAN_PHY_CAP_ATTR_HE_MCS_SET`: the HE MCS/NSS support set.
    pub he_mcs_set: Option<Vec<u8>>,
    /// `NL80211_NAN_PHY_CAP_ATTR_HE_PPE`: the HE PPE thresholds byte array.
    pub he_ppe: Option<Vec<u8>>,
    /// Unknown / unmodelled attributes, preserved on decode and emitted
    /// back so future kernel additions round-trip.
    pub other: Vec<DefaultNla>,
}

impl Nl80211NanPhyCapabilities {
    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(payload) {
            let nla =
                &nla.context("Invalid NL80211_NAN_CAPA_PHY")?;
            match Nl80211NanPhyCapNla::parse(nla)? {
                Nl80211NanPhyCapNla::HtMcsSet(v) => {
                    ret.ht_mcs_set = Some(v)
                }
                Nl80211NanPhyCapNla::HtCapa(v) => ret.ht_capa = Some(v),
                Nl80211NanPhyCapNla::HtAmpduFactor(v) => {
                    ret.ht_ampdu_factor = Some(v)
                }
                Nl80211NanPhyCapNla::HtAmpduDensity(v) => {
                    ret.ht_ampdu_density = Some(v)
                }
                Nl80211NanPhyCapNla::VhtMcsSet(v) => {
                    ret.vht_mcs_set = Some(v)
                }
                Nl80211NanPhyCapNla::VhtCapa(v) => ret.vht_capa = Some(v),
                Nl80211NanPhyCapNla::HeMacCapa(v) => {
                    ret.he_mac_capa = Some(v)
                }
                Nl80211NanPhyCapNla::HePhyCapa(v) => {
                    ret.he_phy_capa = Some(v)
                }
                Nl80211NanPhyCapNla::HeMcsSet(v) => ret.he_mcs_set = Some(v),
                Nl80211NanPhyCapNla::HePpeThresholds(v) => {
                    ret.he_ppe = Some(v)
                }
                Nl80211NanPhyCapNla::Other(nla) => ret.other.push(nla),
            }
        }
        Ok(ret)
    }

    fn to_nlas(&self) -> Vec<Nl80211NanPhyCapNla> {
        let mut ret = Vec::new();
        if let Some(v) = &self.ht_mcs_set {
            ret.push(Nl80211NanPhyCapNla::HtMcsSet(v.clone()));
        }
        if let Some(v) = self.ht_capa {
            ret.push(Nl80211NanPhyCapNla::HtCapa(v));
        }
        if let Some(v) = self.ht_ampdu_factor {
            ret.push(Nl80211NanPhyCapNla::HtAmpduFactor(v));
        }
        if let Some(v) = self.ht_ampdu_density {
            ret.push(Nl80211NanPhyCapNla::HtAmpduDensity(v));
        }
        if let Some(v) = &self.vht_mcs_set {
            ret.push(Nl80211NanPhyCapNla::VhtMcsSet(v.clone()));
        }
        if let Some(v) = self.vht_capa {
            ret.push(Nl80211NanPhyCapNla::VhtCapa(v));
        }
        if let Some(v) = &self.he_mac_capa {
            ret.push(Nl80211NanPhyCapNla::HeMacCapa(v.clone()));
        }
        if let Some(v) = &self.he_phy_capa {
            ret.push(Nl80211NanPhyCapNla::HePhyCapa(v.clone()));
        }
        if let Some(v) = &self.he_mcs_set {
            ret.push(Nl80211NanPhyCapNla::HeMcsSet(v.clone()));
        }
        if let Some(v) = &self.he_ppe {
            ret.push(Nl80211NanPhyCapNla::HePpeThresholds(v.clone()));
        }
        ret.extend(self.other.iter().map(|nla| {
            Nl80211NanPhyCapNla::Other(nla.clone())
        }));
        ret
    }
}

impl From<&Nl80211NanPhyCapabilities> for Vec<Nl80211NanPhyCapNla> {
    fn from(value: &Nl80211NanPhyCapabilities) -> Self {
        value.to_nlas()
    }
}

// Child attribute of `NL80211_ATTR_NAN_CAPABILITIES`
// (enum nl80211_nan_capabilities).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Nl80211NanCapabilityNla {
    ConfigurableSync,
    UserspaceDe,
    OpMode(u8),
    NumAntennas(u8),
    MaxChannelSwitchTime(u16),
    DeviceCapabilities(u8),
    Phy(Vec<Nl80211NanPhyCapNla>),
    Other(DefaultNla),
}

impl Nla for Nl80211NanCapabilityNla {
    fn value_len(&self) -> usize {
        match self {
            Self::ConfigurableSync | Self::UserspaceDe => 0,
            Self::OpMode(_) | Self::NumAntennas(_) => 1,
            Self::DeviceCapabilities(_) => 1,
            Self::MaxChannelSwitchTime(_) => 2,
            Self::Phy(nlas) => nlas.as_slice().buffer_len(),
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::ConfigurableSync => NL80211_NAN_CAPA_CONFIGURABLE_SYNC,
            Self::UserspaceDe => NL80211_NAN_CAPA_USERSPACE_DE,
            Self::OpMode(_) => NL80211_NAN_CAPA_OP_MODE,
            Self::NumAntennas(_) => NL80211_NAN_CAPA_NUM_ANTENNAS,
            Self::MaxChannelSwitchTime(_) => {
                NL80211_NAN_CAPA_MAX_CHANNEL_SWITCH_TIME
            }
            Self::DeviceCapabilities(_) => NL80211_NAN_CAPA_CAPABILITIES,
            Self::Phy(_) => NL80211_NAN_CAPA_PHY | NLA_F_NESTED,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::ConfigurableSync | Self::UserspaceDe => (),
            Self::OpMode(d) | Self::NumAntennas(d) => buffer[0] = *d,
            Self::DeviceCapabilities(d) => buffer[0] = *d,
            Self::MaxChannelSwitchTime(d) => write_u16(buffer, *d),
            Self::Phy(nlas) => nlas.as_slice().emit(buffer),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

/// NAN capabilities of a wiphy, carried in the nested
/// `NL80211_ATTR_NAN_CAPABILITIES` attribute of a `NL80211_CMD_GET_WIPHY`
/// reply.
///
/// Feature availability must be probed per feature from this report rather
/// than treating NAN as one boolean: e.g. a userspace Discovery Engine
/// ([`userspace_de`](Self::userspace_de)) device does not support the
/// legacy offloaded-DE function commands (`ADD_NAN_FUNCTION` /
/// `DEL_NAN_FUNCTION`) at all, while data paths additionally require the
/// PHY capabilities in [`phy`](Self::phy).
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanCapabilities {
    /// `NL80211_NAN_CAPA_CONFIGURABLE_SYNC`: the device supports changing
    /// synchronization (anchor master) behavior via Wi-Fi Aware SDF types.
    pub configurable_sync: bool,
    /// `NL80211_NAN_CAPA_USERSPACE_DE`: service discovery is implemented
    /// by user space; management frames are transported with
    /// `NL80211_CMD_FRAME` and cluster timing notifications arrive as
    /// owner-unicast events. The legacy function commands are unavailable.
    pub userspace_de: bool,
    /// `NL80211_NAN_CAPA_OP_MODE`: operation mode of the device as defined
    /// by the Wi-Fi Aware specification (u8).
    pub op_mode: Option<u8>,
    /// `NL80211_NAN_CAPA_NUM_ANTENNAS`: number of antennas supported for
    /// NAN operations (u8).
    pub num_antennas: Option<u8>,
    /// `NL80211_NAN_CAPA_MAX_CHANNEL_SWITCH_TIME`: maximum time in
    /// microseconds the device needs to switch channels (u16).
    pub max_channel_switch_time: Option<u16>,
    /// `NL80211_NAN_CAPA_CAPABILITIES`: raw device capability bits per
    /// Wi-Fi Aware specification Table 79 (Capabilities field); the bit
    /// layout belongs to that specification, not to this transport layer.
    pub device_capabilities: Option<u8>,
    /// `NL80211_NAN_CAPA_PHY`: band-agnostic PHY capabilities for the NAN
    /// data path.
    pub phy: Option<Nl80211NanPhyCapabilities>,
    /// Unknown / unmodelled capability attributes, preserved on decode and
    /// emitted back so future kernel additions round-trip.
    pub other: Vec<DefaultNla>,
}

impl Nl80211NanCapabilities {
    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(payload) {
            let nla =
                &nla.context("Invalid NL80211_ATTR_NAN_CAPABILITIES")?;
            match nla.kind() {
                NL80211_NAN_CAPA_CONFIGURABLE_SYNC => {
                    ret.configurable_sync = true;
                }
                NL80211_NAN_CAPA_USERSPACE_DE => {
                    ret.userspace_de = true;
                }
                NL80211_NAN_CAPA_OP_MODE => {
                    let err_msg = format!(
                        "Invalid NL80211_NAN_CAPA_OP_MODE value {:?}",
                        nla.value()
                    );
                    ret.op_mode =
                        Some(parse_u8(nla.value()).context(err_msg)?);
                }
                NL80211_NAN_CAPA_NUM_ANTENNAS => {
                    let err_msg = format!(
                        "Invalid NL80211_NAN_CAPA_NUM_ANTENNAS value {:?}",
                        nla.value()
                    );
                    ret.num_antennas =
                        Some(parse_u8(nla.value()).context(err_msg)?);
                }
                NL80211_NAN_CAPA_MAX_CHANNEL_SWITCH_TIME => {
                    let err_msg = format!(
                        "Invalid \
                         NL80211_NAN_CAPA_MAX_CHANNEL_SWITCH_TIME value \
                         {:?}",
                        nla.value()
                    );
                    ret.max_channel_switch_time =
                        Some(parse_u16(nla.value()).context(err_msg)?);
                }
                NL80211_NAN_CAPA_CAPABILITIES => {
                    let err_msg = format!(
                        "Invalid NL80211_NAN_CAPA_CAPABILITIES value {:?}",
                        nla.value()
                    );
                    ret.device_capabilities =
                        Some(parse_u8(nla.value()).context(err_msg)?);
                }
                NL80211_NAN_CAPA_PHY => {
                    ret.phy = Some(Nl80211NanPhyCapabilities::parse(
                        nla.value(),
                    )?);
                }
                _ => ret.other.push(DefaultNla::parse(nla)?),
            }
        }
        Ok(ret)
    }

    pub(crate) fn to_nlas(&self) -> Vec<Nl80211NanCapabilityNla> {
        let mut ret = Vec::new();
        if self.configurable_sync {
            ret.push(Nl80211NanCapabilityNla::ConfigurableSync);
        }
        if self.userspace_de {
            ret.push(Nl80211NanCapabilityNla::UserspaceDe);
        }
        if let Some(v) = self.op_mode {
            ret.push(Nl80211NanCapabilityNla::OpMode(v));
        }
        if let Some(v) = self.num_antennas {
            ret.push(Nl80211NanCapabilityNla::NumAntennas(v));
        }
        if let Some(v) = self.max_channel_switch_time {
            ret.push(Nl80211NanCapabilityNla::MaxChannelSwitchTime(v));
        }
        if let Some(v) = self.device_capabilities {
            ret.push(Nl80211NanCapabilityNla::DeviceCapabilities(v));
        }
        if let Some(phy) = &self.phy {
            ret.push(Nl80211NanCapabilityNla::Phy(Vec::<
                Nl80211NanPhyCapNla,
            >::from(
                phy,
            )));
        }
        ret.extend(self.other.iter().cloned().map(|nla| {
            Nl80211NanCapabilityNla::Other(nla)
        }));
        ret
    }
}
