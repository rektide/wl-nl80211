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
    parse_i8, parse_u16, parse_u8, DecodeError, DefaultNla, Emitable,
    ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable,
};

use crate::{
    bytes::write_u16,
    mac::ETH_ALEN,
};

// enum nl80211_nan_conf_attributes.
const NL80211_NAN_CONF_CLUSTER_ID: u16 = 0;
const NL80211_NAN_CONF_EXTRA_ATTRS: u16 = 1;
const NL80211_NAN_CONF_VENDOR_ELEMS: u16 = 2;
const NL80211_NAN_CONF_BAND_CONFIGS: u16 = 3;
const NL80211_NAN_CONF_SCAN_PERIOD: u16 = 4;
const NL80211_NAN_CONF_SCAN_DWELL_TIME: u16 = 5;
const NL80211_NAN_CONF_DISCOVERY_BEACON_INTERVAL: u16 = 6;
const NL80211_NAN_CONF_NOTIFY_DW: u16 = 7;

/// Child attribute of the nested `NL80211_ATTR_NAN_CONFIG`
/// (enum nl80211_nan_conf_attributes).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Nl80211NanConfNla {
    ClusterId([u8; ETH_ALEN]),
    ExtraAttrs(Vec<u8>),
    VendorElems(Vec<u8>),
    /// The `NL80211_NAN_CONF_BAND_CONFIGS` nested array; every inner vector
    /// is one band configuration entry.
    BandConfigs(Vec<Vec<Nl80211NanBandConfNla>>),
    ScanPeriod(u16),
    ScanDwellTime(u16),
    DiscoveryBeaconInterval(u8),
    NotifyDw,
    Other(DefaultNla),
}

impl Nla for Nl80211NanConfNla {
    fn value_len(&self) -> usize {
        match self {
            Self::ClusterId(_) => ETH_ALEN,
            Self::ExtraAttrs(v) | Self::VendorElems(v) => v.len(),
            Self::BandConfigs(entries) => {
                crate::nan::NanArray::from(entries.as_slice()).buffer_len()
            }
            Self::ScanPeriod(_) | Self::ScanDwellTime(_) => 2,
            Self::DiscoveryBeaconInterval(_) => 1,
            Self::NotifyDw => 0,
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        use netlink_packet_core::NLA_F_NESTED;
        match self {
            Self::ClusterId(_) => NL80211_NAN_CONF_CLUSTER_ID,
            Self::ExtraAttrs(_) => NL80211_NAN_CONF_EXTRA_ATTRS,
            Self::VendorElems(_) => NL80211_NAN_CONF_VENDOR_ELEMS,
            // Nested array of per-band configurations.
            Self::BandConfigs(_) => {
                NL80211_NAN_CONF_BAND_CONFIGS | NLA_F_NESTED
            }
            Self::ScanPeriod(_) => NL80211_NAN_CONF_SCAN_PERIOD,
            Self::ScanDwellTime(_) => NL80211_NAN_CONF_SCAN_DWELL_TIME,
            Self::DiscoveryBeaconInterval(_) => {
                NL80211_NAN_CONF_DISCOVERY_BEACON_INTERVAL
            }
            Self::NotifyDw => NL80211_NAN_CONF_NOTIFY_DW,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::ClusterId(d) => buffer[..ETH_ALEN].copy_from_slice(d),
            Self::ExtraAttrs(v) | Self::VendorElems(v) => {
                buffer[..v.len()].copy_from_slice(v)
            }
            Self::BandConfigs(entries) => crate::nan::NanArray::from(
                entries.as_slice(),
            )
            .emit(buffer),
            Self::ScanPeriod(d) | Self::ScanDwellTime(d) => {
                write_u16(buffer, *d)
            }
            Self::DiscoveryBeaconInterval(d) => buffer[0] = *d,
            Self::NotifyDw => (),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanConfNla
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NL80211_NAN_CONF_CLUSTER_ID => {
                if payload.len() != ETH_ALEN {
                    return Err(format!(
                        "Invalid length of NL80211_NAN_CONF_CLUSTER_ID, \
                         expected length {ETH_ALEN} got {payload:?}"
                    )
                    .into());
                }
                let mut cluster_id = [0u8; ETH_ALEN];
                cluster_id.copy_from_slice(payload);
                Self::ClusterId(cluster_id)
            }
            NL80211_NAN_CONF_EXTRA_ATTRS => {
                Self::ExtraAttrs(payload.to_vec())
            }
            NL80211_NAN_CONF_VENDOR_ELEMS => {
                Self::VendorElems(payload.to_vec())
            }
            NL80211_NAN_CONF_BAND_CONFIGS => {
                let mut entries = Vec::new();
                for entry in NlasIterator::new(payload) {
                    let entry = &entry.context(
                        "Invalid NL80211_NAN_CONF_BAND_CONFIGS entry",
                    )?;
                    let mut attrs = Vec::new();
                    for nla in NlasIterator::new(entry.value()) {
                        let nla = &nla.context(
                            "Invalid NL80211_NAN_CONF_BAND_CONFIGS",
                        )?;
                        attrs.push(Nl80211NanBandConfNla::parse(nla)?);
                    }
                    entries.push(attrs);
                }
                Self::BandConfigs(entries)
            }
            NL80211_NAN_CONF_SCAN_PERIOD => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_CONF_SCAN_PERIOD value {payload:?}"
                );
                Self::ScanPeriod(parse_u16(payload).context(err_msg)?)
            }
            NL80211_NAN_CONF_SCAN_DWELL_TIME => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_CONF_SCAN_DWELL_TIME value \
                     {payload:?}"
                );
                Self::ScanDwellTime(parse_u16(payload).context(err_msg)?)
            }
            NL80211_NAN_CONF_DISCOVERY_BEACON_INTERVAL => {
                let err_msg = format!(
                    "Invalid \
                     NL80211_NAN_CONF_DISCOVERY_BEACON_INTERVAL value \
                     {payload:?}"
                );
                Self::DiscoveryBeaconInterval(
                    parse_u8(payload).context(err_msg)?,
                )
            }
            NL80211_NAN_CONF_NOTIFY_DW => Self::NotifyDw,
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

// enum nl80211_nan_band_conf_attributes.
const NL80211_NAN_BAND_CONF_BAND: u16 = 0;
const NL80211_NAN_BAND_CONF_FREQ: u16 = 1;
const NL80211_NAN_BAND_CONF_RSSI_CLOSE: u16 = 2;
const NL80211_NAN_BAND_CONF_RSSI_MIDDLE: u16 = 3;
const NL80211_NAN_BAND_CONF_WAKE_DW: u16 = 4;
const NL80211_NAN_BAND_CONF_DISABLE_SCAN: u16 = 5;

#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Nl80211NanBandConfNla {
    /// Band (`enum nl80211_band`) this configuration applies to.
    Band(u8),
    /// Discovery frequency (MHz) used in the 5 GHz band while the primary
    /// discovery window runs elsewhere.
    Freq(u16),
    RssiClose(i8),
    RssiMiddle(i8),
    WakeDw(u8),
    DisableScan,
    Other(DefaultNla),
}

impl Nla for Nl80211NanBandConfNla {
    fn value_len(&self) -> usize {
        match self {
            Self::Band(_)
            | Self::RssiClose(_)
            | Self::RssiMiddle(_)
            | Self::WakeDw(_) => 1,
            Self::Freq(_) => 2,
            Self::DisableScan => 0,
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Band(_) => NL80211_NAN_BAND_CONF_BAND,
            Self::Freq(_) => NL80211_NAN_BAND_CONF_FREQ,
            Self::RssiClose(_) => NL80211_NAN_BAND_CONF_RSSI_CLOSE,
            Self::RssiMiddle(_) => NL80211_NAN_BAND_CONF_RSSI_MIDDLE,
            Self::WakeDw(_) => NL80211_NAN_BAND_CONF_WAKE_DW,
            Self::DisableScan => NL80211_NAN_BAND_CONF_DISABLE_SCAN,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::Band(d) => buffer[0] = *d,
            Self::Freq(d) => write_u16(buffer, *d),
            // The kernel reads these thresholds with nla_get_s8(); keep the
            // signed value intact through parse and emit.
            Self::RssiClose(d) | Self::RssiMiddle(d) => {
                buffer[0] = *d as u8
            }
            Self::WakeDw(d) => buffer[0] = *d,
            Self::DisableScan => (),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanBandConfNla
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NL80211_NAN_BAND_CONF_BAND => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_BAND_CONF_BAND value {payload:?}"
                );
                Self::Band(parse_u8(payload).context(err_msg)?)
            }
            NL80211_NAN_BAND_CONF_FREQ => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_BAND_CONF_FREQ value {payload:?}"
                );
                Self::Freq(parse_u16(payload).context(err_msg)?)
            }
            NL80211_NAN_BAND_CONF_RSSI_CLOSE => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_BAND_CONF_RSSI_CLOSE value \
                     {payload:?}"
                );
                Self::RssiClose(parse_i8(payload).context(err_msg)?)
            }
            NL80211_NAN_BAND_CONF_RSSI_MIDDLE => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_BAND_CONF_RSSI_MIDDLE value \
                     {payload:?}"
                );
                Self::RssiMiddle(parse_i8(payload).context(err_msg)?)
            }
            NL80211_NAN_BAND_CONF_WAKE_DW => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_BAND_CONF_WAKE_DW value \
                     {payload:?}"
                );
                Self::WakeDw(parse_u8(payload).context(err_msg)?)
            }
            NL80211_NAN_BAND_CONF_DISABLE_SCAN => Self::DisableScan,
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

/// Per-band NAN configuration, one entry of the nested
/// `NL80211_NAN_CONF_BAND_CONFIGS` array of
/// [`Nl80211NanConfig`](crate::Nl80211NanConfig).
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanBandConfig {
    /// `NL80211_NAN_BAND_CONF_BAND`: the band this configuration applies
    /// to, a `enum nl80211_band` value (u8 on the wire: 0 = 2.4 GHz, 1 =
    /// 5 GHz, 3 = 6 GHz, ...).
    pub band: Option<u8>,
    /// `NL80211_NAN_BAND_CONF_FREQ`: discovery frequency in MHz used in
    /// the 5 GHz band when the primary discovery window runs elsewhere
    /// (u16).
    pub freq_5mhz: Option<u16>,
    /// `NL80211_NAN_BAND_CONF_RSSI_CLOSE`: RSSI threshold above which a
    /// peer is considered in close range (s8, dBm).
    pub rssi_close: Option<i8>,
    /// `NL80211_NAN_BAND_CONF_RSSI_MIDDLE`: RSSI threshold between close
    /// and far range (s8, dBm).
    pub rssi_middle: Option<i8>,
    /// `NL80211_NAN_BAND_CONF_WAKE_DW`: how many discovery windows the
    /// device wakes up for per 512 TU period (u8, kernel accepts at most
    /// 5).
    pub wake_dw: Option<u8>,
    /// `NL80211_NAN_BAND_CONF_DISABLE_SCAN`: disable scanning on this
    /// band.
    pub disable_scan: bool,
    /// Unknown / unmodelled attributes, preserved on decode and emitted
    /// back so future kernel additions round-trip.
    pub other: Vec<DefaultNla>,
}

impl From<&Nl80211NanBandConfig> for Vec<Nl80211NanBandConfNla> {
    fn from(value: &Nl80211NanBandConfig) -> Self {
        let mut ret = Vec::new();
        if let Some(band) = value.band {
            ret.push(Nl80211NanBandConfNla::Band(band));
        }
        if let Some(freq) = value.freq_5mhz {
            ret.push(Nl80211NanBandConfNla::Freq(freq));
        }
        if let Some(rssi) = value.rssi_close {
            ret.push(Nl80211NanBandConfNla::RssiClose(rssi));
        }
        if let Some(rssi) = value.rssi_middle {
            ret.push(Nl80211NanBandConfNla::RssiMiddle(rssi));
        }
        if let Some(wake_dw) = value.wake_dw {
            ret.push(Nl80211NanBandConfNla::WakeDw(wake_dw));
        }
        if value.disable_scan {
            ret.push(Nl80211NanBandConfNla::DisableScan);
        }
        ret.extend(
            value
                .other
                .iter()
                .map(|nla| Nl80211NanBandConfNla::Other(nla.clone())),
        );
        ret
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanBandConfig
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(buf.value()) {
            let nla =
                &nla.context("Invalid NL80211_NAN_BAND_CONFIG")?;
            match Nl80211NanBandConfNla::parse(nla)? {
                Nl80211NanBandConfNla::Band(v) => ret.band = Some(v),
                Nl80211NanBandConfNla::Freq(v) => ret.freq_5mhz = Some(v),
                Nl80211NanBandConfNla::RssiClose(v) => {
                    ret.rssi_close = Some(v)
                }
                Nl80211NanBandConfNla::RssiMiddle(v) => {
                    ret.rssi_middle = Some(v)
                }
                Nl80211NanBandConfNla::WakeDw(v) => ret.wake_dw = Some(v),
                Nl80211NanBandConfNla::DisableScan => ret.disable_scan = true,
                Nl80211NanBandConfNla::Other(nla) => ret.other.push(nla),
            }
        }
        Ok(ret)
    }
}

/// Extended NAN cluster configuration, carried as the nested
/// `NL80211_ATTR_NAN_CONFIG` attribute of `NL80211_CMD_START_NAN` /
/// `NL80211_CMD_CHANGE_NAN_CONFIG`.
///
/// With `CHANGE_NAN_CONFIG`, user space must provide all previously
/// configured nested attributes again, even when unchanged.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanConfig {
    /// `NL80211_NAN_CONF_CLUSTER_ID`: the cluster ID to join or create, a
    /// MAC-like six-byte value. When omitted the kernel picks one.
    pub cluster_id: Option<[u8; ETH_ALEN]>,
    /// `NL80211_NAN_CONF_EXTRA_ATTRS`: additional Wi-Fi Aware attributes to
    /// publish in Service Discovery Frames, as a raw attribute blob.
    pub extra_attrs: Option<Vec<u8>>,
    /// `NL80211_NAN_CONF_VENDOR_ELEMS`: vendor information elements added
    /// to NAN frames, as a raw IE stream.
    pub vendor_elems: Option<Vec<u8>>,
    /// `NL80211_NAN_CONF_BAND_CONFIGS`: per-band configuration entries,
    /// carried as a kernel nested array.
    pub band_configs: Vec<Nl80211NanBandConfig>,
    /// `NL80211_NAN_CONF_SCAN_PERIOD`: scan period in discovery windows
    /// (u16). Zero disables scanning.
    pub scan_period: Option<u16>,
    /// `NL80211_NAN_CONF_SCAN_DWELL_TIME`: scan dwell time in TUs (u16,
    /// kernel accepts 50-512).
    pub scan_dwell_time: Option<u16>,
    /// `NL80211_NAN_CONF_DISCOVERY_BEACON_INTERVAL`: discovery beacon
    /// interval in TUs (u8, kernel accepts 50-200).
    pub discovery_beacon_interval: Option<u8>,
    /// `NL80211_NAN_CONF_NOTIFY_DW`: request
    /// [`Nl80211Command::NanNextDwNotification`](crate::Nl80211Command::NanNextDwNotification)
    /// owner-unicast events.
    pub notify_dw: bool,
    /// Unknown / unmodelled attributes, preserved on decode and emitted
    /// back so future kernel additions round-trip.
    pub other: Vec<DefaultNla>,
}

impl Nl80211NanConfig {
    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(payload) {
            let nla = &nla.context("Invalid NL80211_ATTR_NAN_CONFIG")?;
            match Nl80211NanConfNla::parse(nla)? {
                Nl80211NanConfNla::ClusterId(v) => ret.cluster_id = Some(v),
                Nl80211NanConfNla::ExtraAttrs(v) => {
                    ret.extra_attrs = Some(v)
                }
                Nl80211NanConfNla::VendorElems(v) => {
                    ret.vendor_elems = Some(v)
                }
                Nl80211NanConfNla::BandConfigs(entries) => {
                    ret.band_configs = entries
                        .into_iter()
                        .map(|attrs| {
                            Nl80211NanBandConfig::from_nlas(&attrs)
                        })
                        .collect();
                }
                Nl80211NanConfNla::ScanPeriod(v) => ret.scan_period = Some(v),
                Nl80211NanConfNla::ScanDwellTime(v) => {
                    ret.scan_dwell_time = Some(v)
                }
                Nl80211NanConfNla::DiscoveryBeaconInterval(v) => {
                    ret.discovery_beacon_interval = Some(v)
                }
                Nl80211NanConfNla::NotifyDw => ret.notify_dw = true,
                Nl80211NanConfNla::Other(nla) => ret.other.push(nla),
            }
        }
        Ok(ret)
    }

    pub(crate) fn to_nlas(&self) -> Vec<Nl80211NanConfNla> {
        let mut ret = Vec::new();
        if let Some(v) = &self.cluster_id {
            ret.push(Nl80211NanConfNla::ClusterId(*v));
        }
        if let Some(v) = &self.extra_attrs {
            ret.push(Nl80211NanConfNla::ExtraAttrs(v.clone()));
        }
        if let Some(v) = &self.vendor_elems {
            ret.push(Nl80211NanConfNla::VendorElems(v.clone()));
        }
        if !self.band_configs.is_empty() {
            ret.push(Nl80211NanConfNla::BandConfigs(
                self.band_configs
                    .iter()
                    .map(|conf| Vec::<Nl80211NanBandConfNla>::from(conf))
                    .collect(),
            ));
        }
        if let Some(v) = self.scan_period {
            ret.push(Nl80211NanConfNla::ScanPeriod(v));
        }
        if let Some(v) = self.scan_dwell_time {
            ret.push(Nl80211NanConfNla::ScanDwellTime(v));
        }
        if let Some(v) = self.discovery_beacon_interval {
            ret.push(Nl80211NanConfNla::DiscoveryBeaconInterval(v));
        }
        if self.notify_dw {
            ret.push(Nl80211NanConfNla::NotifyDw);
        }
        ret.extend(
            self.other
                .iter()
                .cloned()
                .map(Nl80211NanConfNla::Other),
        );
        ret
    }
}

impl Nl80211NanBandConfig {
    fn from_nlas(attrs: &[Nl80211NanBandConfNla]) -> Self {
        let mut ret = Self::default();
        for attr in attrs {
            match attr {
                Nl80211NanBandConfNla::Band(v) => ret.band = Some(*v),
                Nl80211NanBandConfNla::Freq(v) => ret.freq_5mhz = Some(*v),
                Nl80211NanBandConfNla::RssiClose(v) => {
                    ret.rssi_close = Some(*v)
                }
                Nl80211NanBandConfNla::RssiMiddle(v) => {
                    ret.rssi_middle = Some(*v)
                }
                Nl80211NanBandConfNla::WakeDw(v) => ret.wake_dw = Some(*v),
                Nl80211NanBandConfNla::DisableScan => ret.disable_scan = true,
                Nl80211NanBandConfNla::Other(nla) => {
                    ret.other.push(nla.clone())
                }
            }
        }
        ret
    }
}
