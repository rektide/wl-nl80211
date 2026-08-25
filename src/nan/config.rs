// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    parse_i8, parse_u16, parse_u8, DecodeError, DefaultNla, Emitable,
    ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable, NLA_F_NESTED,
};

use crate::{bytes::write_u16, Nl80211BandType};

use super::{exact, parse_nlas};

const CLUSTER_ID: u16 = 1;
const EXTRA_ATTRS: u16 = 2;
const VENDOR_ELEMS: u16 = 3;
const BAND_CONFIGS: u16 = 4;
const SCAN_PERIOD: u16 = 5;
const SCAN_DWELL_TIME: u16 = 6;
const DISCOVERY_BEACON_INTERVAL: u16 = 7;
const NOTIFY_DW: u16 = 8;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanConfigAttr {
    ClusterId([u8; 6]),
    ExtraAttributes(Vec<u8>),
    VendorElements(Vec<u8>),
    BandConfigs(Vec<Nl80211NanBandConfig>),
    ScanPeriod(u16),
    ScanDwellTime(u16),
    DiscoveryBeaconInterval(u8),
    NotifyDiscoveryWindow,
    Other(DefaultNla),
}

impl Nla for Nl80211NanConfigAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::ClusterId(_) => 6,
            Self::ExtraAttributes(v) | Self::VendorElements(v) => v.len(),
            Self::BandConfigs(v) => v.as_slice().buffer_len(),
            Self::ScanPeriod(_) | Self::ScanDwellTime(_) => 2,
            Self::DiscoveryBeaconInterval(_) => 1,
            Self::NotifyDiscoveryWindow => 0,
            Self::Other(v) => v.value_len(),
        }
    }
    fn kind(&self) -> u16 {
        match self {
            Self::ClusterId(_) => CLUSTER_ID,
            Self::ExtraAttributes(_) => EXTRA_ATTRS,
            Self::VendorElements(_) => VENDOR_ELEMS,
            Self::BandConfigs(_) => BAND_CONFIGS | NLA_F_NESTED,
            Self::ScanPeriod(_) => SCAN_PERIOD,
            Self::ScanDwellTime(_) => SCAN_DWELL_TIME,
            Self::DiscoveryBeaconInterval(_) => DISCOVERY_BEACON_INTERVAL,
            Self::NotifyDiscoveryWindow => NOTIFY_DW,
            Self::Other(v) => v.kind(),
        }
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::ClusterId(v) => buffer.copy_from_slice(v),
            Self::ExtraAttributes(v) | Self::VendorElements(v) => {
                buffer.copy_from_slice(v)
            }
            Self::BandConfigs(v) => v.as_slice().emit(buffer),
            Self::ScanPeriod(v) | Self::ScanDwellTime(v) => {
                write_u16(buffer, *v)
            }
            Self::DiscoveryBeaconInterval(v) => buffer[0] = *v,
            Self::NotifyDiscoveryWindow => {}
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanConfigAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind() {
            CLUSTER_ID => Self::ClusterId(exact(p, "NAN cluster ID")?),
            EXTRA_ATTRS => Self::ExtraAttributes(p.to_vec()),
            VENDOR_ELEMS => Self::VendorElements(p.to_vec()),
            BAND_CONFIGS => {
                let mut entries = Vec::new();
                for nla in NlasIterator::new(p) {
                    entries.push(Nl80211NanBandConfig::parse(
                        &nla.context("invalid NAN band configuration list")?,
                    )?);
                }
                Self::BandConfigs(entries)
            }
            SCAN_PERIOD => Self::ScanPeriod(
                parse_u16(p).context("invalid NAN scan period")?,
            ),
            SCAN_DWELL_TIME => Self::ScanDwellTime(
                parse_u16(p).context("invalid NAN scan dwell time")?,
            ),
            DISCOVERY_BEACON_INTERVAL => Self::DiscoveryBeaconInterval(
                parse_u8(p).context("invalid NAN discovery beacon interval")?,
            ),
            NOTIFY_DW => Self::NotifyDiscoveryWindow,
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN configuration")?,
            ),
        })
    }
}

/// One indexed entry in `NL80211_NAN_CONF_BAND_CONFIGS`.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanBandConfig {
    pub index: u16,
    pub attributes: Vec<Nl80211NanBandConfigAttr>,
}

impl Nl80211NanBandConfig {
    pub fn new(index: u16, attributes: Vec<Nl80211NanBandConfigAttr>) -> Self {
        Self { index, attributes }
    }
}

impl Nla for Nl80211NanBandConfig {
    fn value_len(&self) -> usize {
        self.attributes.as_slice().buffer_len()
    }
    fn kind(&self) -> u16 {
        self.index | NLA_F_NESTED
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        self.attributes.as_slice().emit(buffer)
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanBandConfig
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind(),
            attributes: parse_nlas(
                buf.value(),
                "invalid NAN band configuration",
            )?,
        })
    }
}

const BAND: u16 = 1;
const FREQ: u16 = 2;
const RSSI_CLOSE: u16 = 3;
const RSSI_MIDDLE: u16 = 4;
const WAKE_DW: u16 = 5;
const DISABLE_SCAN: u16 = 6;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanBandConfigAttr {
    Band(Nl80211BandType),
    Frequency(u16),
    RssiClose(i8),
    RssiMiddle(i8),
    WakeDiscoveryWindow(u8),
    DisableScan,
    Other(DefaultNla),
}

impl Nla for Nl80211NanBandConfigAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::Band(_)
            | Self::RssiClose(_)
            | Self::RssiMiddle(_)
            | Self::WakeDiscoveryWindow(_) => 1,
            Self::Frequency(_) => 2,
            Self::DisableScan => 0,
            Self::Other(v) => v.value_len(),
        }
    }
    fn kind(&self) -> u16 {
        match self {
            Self::Band(_) => BAND,
            Self::Frequency(_) => FREQ,
            Self::RssiClose(_) => RSSI_CLOSE,
            Self::RssiMiddle(_) => RSSI_MIDDLE,
            Self::WakeDiscoveryWindow(_) => WAKE_DW,
            Self::DisableScan => DISABLE_SCAN,
            Self::Other(v) => v.kind(),
        }
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::Band(v) => buffer[0] = u16::from(*v) as u8,
            Self::Frequency(v) => write_u16(buffer, *v),
            Self::RssiClose(v) | Self::RssiMiddle(v) => buffer[0] = *v as u8,
            Self::WakeDiscoveryWindow(v) => buffer[0] = *v,
            Self::DisableScan => {}
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanBandConfigAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind() {
            BAND => Self::Band(Nl80211BandType::from(
                parse_u8(p).context("invalid NAN band")? as u16,
            )),
            FREQ => Self::Frequency(
                parse_u16(p).context("invalid NAN discovery frequency")?,
            ),
            RSSI_CLOSE => {
                Self::RssiClose(parse_i8(p).context("invalid NAN close RSSI")?)
            }
            RSSI_MIDDLE => Self::RssiMiddle(
                parse_i8(p).context("invalid NAN middle RSSI")?,
            ),
            WAKE_DW => Self::WakeDiscoveryWindow(
                parse_u8(p).context("invalid NAN wake DW")?,
            ),
            DISABLE_SCAN => Self::DisableScan,
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN band configuration")?,
            ),
        })
    }
}
