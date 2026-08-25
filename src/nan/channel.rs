// SPDX-License-Identifier: MIT

// Most documentation comments are copied and modified from linux kernel
// include/uapi/linux/nl80211.h which is holding these license disclaimer:
/*
 * 802.11 netlink interface public header
 *
 * Copyright 2006-2010 Johannes Berg <johannes@sipsolutions.net>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 */

use netlink_packet_core::{
    DecodeError, ErrorContext, NlaBuffer, NlasIterator, Parseable,
};

use crate::{Nl80211Attr, Nl80211ChannelWidth};

/// A slot value of `NL80211_ATTR_NAN_TIME_SLOTS` marking the time slot as
/// unscheduled.
pub const NL80211_NAN_SCHED_NOT_AVAIL_SLOT: u8 = 0xff;

/// One NAN channel definition, carried as the (repeated) nested
/// `NL80211_ATTR_NAN_CHANNEL` attribute.
///
/// The children are ordinary top-level channel-definition attributes
/// (`NL80211_ATTR_WIPHY_FREQ`, `NL80211_ATTR_CHANNEL_WIDTH`,
/// `NL80211_ATTR_CENTER_FREQ1`, ...) followed by the NAN specific
/// `NL80211_ATTR_NAN_CHANNEL_ENTRY` and `NL80211_ATTR_NAN_RX_NSS`.
///
/// With `NL80211_CMD_NAN_SET_LOCAL_SCHED` / `NL80211_CMD_NAN_SET_PEER_SCHED`
/// both [`entry`](Self::entry) and [`rx_nss`](Self::rx_nss) are mandatory.
/// With the `NL80211_CMD_NAN_CHANNEL_EVAC` notification only the channel
/// definition part is present. Unmodelled channel-definition attributes
/// (e.g. `NL80211_ATTR_CENTER_FREQ1_OFFSET`) are preserved in
/// [`other`](Self::other) and emitted back unchanged.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanChannel {
    /// `NL80211_ATTR_WIPHY_FREQ`: control frequency in MHz.
    pub freq_mhz: Option<u32>,
    /// `NL80211_ATTR_WIPHY_FREQ_OFFSET`: frequency offset in kHz.
    pub freq_offset_khz: Option<u32>,
    /// `NL80211_ATTR_CHANNEL_WIDTH`: channel width of this definition.
    pub channel_width: Option<Nl80211ChannelWidth>,
    /// `NL80211_ATTR_CENTER_FREQ1`: center frequency of the whole band in
    /// MHz.
    pub center_freq1_mhz: Option<u32>,
    /// `NL80211_ATTR_CENTER_FREQ2`: center frequency of the secondary part
    /// in MHz, for 80+80 MHz configurations.
    pub center_freq2_mhz: Option<u32>,
    /// `NL80211_ATTR_NAN_CHANNEL_ENTRY`: six-byte Channel Entry as defined
    /// by the Wi-Fi Aware specification Table 100 (Channel Entry format for
    /// the NAN Availability attribute).
    pub entry: Option<[u8; 6]>,
    /// `NL80211_ATTR_NAN_RX_NSS`: RX spatial-stream count used on this
    /// channel (u8).
    pub rx_nss: Option<u8>,
    /// Unmodelled channel-definition attributes, preserved on decode and
    /// emitted back so future kernel additions round-trip.
    pub other: Vec<Nl80211Attr>,
}

impl Nl80211NanChannel {
    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(payload) {
            let nla = &nla.context("Invalid NL80211_ATTR_NAN_CHANNEL")?;
            match Nl80211Attr::parse(nla)? {
                Nl80211Attr::WiphyFreq(v) => ret.freq_mhz = Some(v),
                Nl80211Attr::WiphyFreqOffset(v) => {
                    ret.freq_offset_khz = Some(v)
                }
                Nl80211Attr::ChannelWidth(v) => ret.channel_width = Some(v),
                Nl80211Attr::CenterFreq1(v) => ret.center_freq1_mhz = Some(v),
                Nl80211Attr::CenterFreq2(v) => ret.center_freq2_mhz = Some(v),
                Nl80211Attr::NanChannelEntry(entry) => {
                    ret.entry = Some(entry)
                }
                Nl80211Attr::NanRxNss(rx_nss) => ret.rx_nss = Some(rx_nss),
                attr => ret.other.push(attr),
            }
        }
        Ok(ret)
    }

    fn to_attrs(&self) -> Vec<Nl80211Attr> {
        let mut ret = Vec::new();
        if let Some(v) = self.freq_mhz {
            ret.push(Nl80211Attr::WiphyFreq(v));
        }
        if let Some(v) = self.freq_offset_khz {
            ret.push(Nl80211Attr::WiphyFreqOffset(v));
        }
        if let Some(v) = self.channel_width {
            ret.push(Nl80211Attr::ChannelWidth(v));
        }
        if let Some(v) = self.center_freq1_mhz {
            ret.push(Nl80211Attr::CenterFreq1(v));
        }
        if let Some(v) = self.center_freq2_mhz {
            ret.push(Nl80211Attr::CenterFreq2(v));
        }
        ret.extend(self.other.iter().cloned());
        if let Some(entry) = &self.entry {
            ret.push(Nl80211Attr::NanChannelEntry(*entry));
        }
        if let Some(rx_nss) = self.rx_nss {
            ret.push(Nl80211Attr::NanRxNss(rx_nss));
        }
        ret
    }
}

impl From<&Nl80211NanChannel> for Vec<Nl80211Attr> {
    fn from(value: &Nl80211NanChannel) -> Self {
        value.to_attrs()
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanChannel
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Self::parse(buf.value())
    }
}
