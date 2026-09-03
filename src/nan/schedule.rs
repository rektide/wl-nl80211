// SPDX-License-Identifier: MIT

use std::{collections::HashSet, num::NonZeroU8};

use netlink_packet_core::{
    parse_u8, DecodeError, DefaultNla, Emitable, ErrorContext, Nla, NlaBuffer,
    Parseable, NLA_F_NESTED,
};

use crate::{Nl80211Attr, Nl80211ChannelWidth, Nl80211HtWiphyChannelType};

use super::{exact, parse_nlas};

pub const NAN_SCHED_NOT_AVAILABLE: u8 = 0xff;

/// Typed view over the children of a repeated `NL80211_ATTR_NAN_CHANNEL`.
///
/// Schedule requests require [`Self::entry`] and [`Self::rx_nss`]. A
/// `NL80211_CMD_NAN_CHANNEL_EVAC` event carries only the channel-definition
/// fields, so those NAN-specific fields are optional in the shared view.
/// Wi-Fi Aware interpretation of the opaque channel entry remains outside this
/// transport type.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanChannel {
    /// `NL80211_ATTR_WIPHY_FREQ`, the required control frequency in MHz.
    pub frequency_mhz: u32,
    /// `NL80211_ATTR_WIPHY_FREQ_OFFSET`, in kHz.
    pub frequency_offset_khz: Option<u32>,
    /// Optional legacy HT channel-definition form.
    pub channel_type: Option<Nl80211HtWiphyChannelType>,
    /// `NL80211_ATTR_CHANNEL_WIDTH`, when explicitly present.
    pub channel_width: Option<Nl80211ChannelWidth>,
    /// `NL80211_ATTR_CENTER_FREQ1`, in MHz.
    pub center_frequency1_mhz: Option<u32>,
    /// `NL80211_ATTR_CENTER_FREQ2`, in MHz.
    pub center_frequency2_mhz: Option<u32>,
    /// Opaque six-byte Wi-Fi Aware Channel Entry used by schedules.
    pub entry: Option<[u8; 6]>,
    /// Raw RX spatial-stream count used by schedules.
    pub rx_nss: Option<u8>,
    /// Future and currently unmodeled channel-definition children.
    pub other: Vec<Nl80211Attr>,
}

impl Nl80211NanChannel {
    /// Construct a complete channel for a local or peer schedule.
    pub fn new(
        frequency_mhz: u32,
        width: Nl80211ChannelWidth,
        channel_entry: [u8; 6],
        rx_nss: NonZeroU8,
    ) -> Self {
        Self {
            frequency_mhz,
            frequency_offset_khz: None,
            channel_type: None,
            channel_width: Some(width),
            center_frequency1_mhz: None,
            center_frequency2_mhz: None,
            entry: Some(channel_entry),
            rx_nss: Some(rx_nss.get()),
            other: Vec::new(),
        }
    }

    pub fn center_frequency1(mut self, frequency_mhz: u32) -> Self {
        self.center_frequency1_mhz = Some(frequency_mhz);
        self
    }

    pub fn center_frequency2(mut self, frequency_mhz: u32) -> Self {
        self.center_frequency2_mhz = Some(frequency_mhz);
        self
    }

    /// Decode parsed channel children into the typed view.
    ///
    /// Known duplicates resolve last-wins. The pinned kernel does not repeat
    /// channel children; rejecting duplicates can be added later as an
    /// optional strict mode without changing this default ABI view.
    pub fn parse(attributes: &[Nl80211Attr]) -> Result<Self, DecodeError> {
        let mut frequency_mhz = None;
        let mut view = Self {
            frequency_mhz: 0,
            frequency_offset_khz: None,
            channel_type: None,
            channel_width: None,
            center_frequency1_mhz: None,
            center_frequency2_mhz: None,
            entry: None,
            rx_nss: None,
            other: Vec::new(),
        };
        for attr in attributes {
            match attr {
                Nl80211Attr::WiphyFreq(value) => frequency_mhz = Some(*value),
                Nl80211Attr::WiphyFreqOffset(value) => {
                    view.frequency_offset_khz = Some(*value);
                }
                Nl80211Attr::WiphyChannelType(value) => {
                    view.channel_type = Some(*value);
                }
                Nl80211Attr::ChannelWidth(value) => {
                    view.channel_width = Some(*value);
                }
                Nl80211Attr::CenterFreq1(value) => {
                    view.center_frequency1_mhz = Some(*value);
                }
                Nl80211Attr::CenterFreq2(value) => {
                    view.center_frequency2_mhz = Some(*value);
                }
                Nl80211Attr::NanChannelEntry(value) => {
                    view.entry = Some(*value);
                }
                Nl80211Attr::NanRxNss(value) => view.rx_nss = Some(*value),
                _ => view.other.push(attr.clone()),
            }
        }
        view.frequency_mhz = frequency_mhz.ok_or_else(|| {
            DecodeError::from(
                "Invalid NAN channel: missing required WIPHY_FREQ child",
            )
        })?;
        Ok(view)
    }

    /// Re-encode this view as `NL80211_ATTR_NAN_CHANNEL` children.
    ///
    /// The order is a crate convention, not a request-side kernel requirement:
    /// modelled generic chandef fields follow `nl80211_send_chandef()`, retained
    /// children follow in their relative order, then the NAN schedule fields.
    pub fn to_attrs(&self) -> Vec<Nl80211Attr> {
        let mut attributes = vec![Nl80211Attr::WiphyFreq(self.frequency_mhz)];
        if let Some(value) = self.frequency_offset_khz {
            attributes.push(Nl80211Attr::WiphyFreqOffset(value));
        }
        if let Some(value) = self.channel_type {
            attributes.push(Nl80211Attr::WiphyChannelType(value));
        }
        if let Some(value) = self.channel_width {
            attributes.push(Nl80211Attr::ChannelWidth(value));
        }
        if let Some(value) = self.center_frequency1_mhz {
            attributes.push(Nl80211Attr::CenterFreq1(value));
        }
        if let Some(value) = self.center_frequency2_mhz {
            attributes.push(Nl80211Attr::CenterFreq2(value));
        }
        attributes.extend(self.other.iter().cloned());
        if let Some(value) = self.entry {
            attributes.push(Nl80211Attr::NanChannelEntry(value));
        }
        if let Some(value) = self.rx_nss {
            attributes.push(Nl80211Attr::NanRxNss(value));
        }
        attributes
    }

    fn validate_for_schedule(&self) -> Result<(), &'static str> {
        if self.entry.is_none() {
            return Err("a NAN schedule channel requires a channel entry");
        }
        if !matches!(self.rx_nss, Some(value) if value != 0) {
            return Err("a NAN schedule channel requires a nonzero RX NSS");
        }
        Ok(())
    }
}

impl TryFrom<Vec<Nl80211Attr>> for Nl80211NanChannel {
    type Error = DecodeError;

    fn try_from(attributes: Vec<Nl80211Attr>) -> Result<Self, Self::Error> {
        Self::parse(&attributes)
    }
}

/// One indexed peer schedule map.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanPeerMap {
    index: u16,
    attributes: Vec<Nl80211NanPeerMapAttr>,
}

impl Nl80211NanPeerMap {
    pub fn new(
        index: u16,
        map_id: u8,
        time_slots: [u8; 32],
    ) -> Result<Self, &'static str> {
        if map_id > 15 {
            return Err("a NAN peer map ID must be at most 15");
        }
        Ok(Self {
            index,
            attributes: vec![
                Nl80211NanPeerMapAttr::MapId(map_id),
                Nl80211NanPeerMapAttr::TimeSlots(time_slots),
            ],
        })
    }
    pub fn from_raw_attributes(
        index: u16,
        attributes: Vec<Nl80211NanPeerMapAttr>,
    ) -> Self {
        Self { index, attributes }
    }
    pub fn index(&self) -> u16 {
        self.index
    }
    pub fn attributes(&self) -> &[Nl80211NanPeerMapAttr] {
        &self.attributes
    }
    pub fn into_raw_parts(self) -> (u16, Vec<Nl80211NanPeerMapAttr>) {
        (self.index, self.attributes)
    }
}
impl Nla for Nl80211NanPeerMap {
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
    for Nl80211NanPeerMap
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind(),
            attributes: parse_nlas(buf.value(), "invalid NAN peer map")?,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanPeerMapAttr {
    MapId(u8),
    TimeSlots([u8; 32]),
    Other(DefaultNla),
}
impl Nla for Nl80211NanPeerMapAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::MapId(_) => 1,
            Self::TimeSlots(_) => 32,
            Self::Other(v) => v.value_len(),
        }
    }
    fn kind(&self) -> u16 {
        match self {
            Self::MapId(_) => 1,
            Self::TimeSlots(_) => 2,
            Self::Other(v) => v.kind(),
        }
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::MapId(v) => buffer[0] = *v,
            Self::TimeSlots(v) => buffer.copy_from_slice(v),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}
impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanPeerMapAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(match buf.kind() {
            1 => Self::MapId(
                parse_u8(buf.value()).context("invalid NAN peer map ID")?,
            ),
            2 => {
                Self::TimeSlots(exact(buf.value(), "NAN peer map time slots")?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN peer map attribute")?,
            ),
        })
    }
}

/// Checked local schedule request payload.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanLocalSchedule {
    time_slots: [u8; 32],
    channels: Vec<Nl80211NanChannel>,
    availability: Option<Vec<u8>>,
    deferred: bool,
}

impl Nl80211NanLocalSchedule {
    pub fn new(
        time_slots: [u8; 32],
        channels: Vec<Nl80211NanChannel>,
        availability: Vec<u8>,
        deferred: bool,
    ) -> Result<Self, &'static str> {
        validate_availability(&availability)?;
        if time_slots
            .iter()
            .all(|slot| *slot == NAN_SCHED_NOT_AVAILABLE)
        {
            return Err(
                "a non-empty local schedule must make a slot available",
            );
        }
        validate_slots(&time_slots, channels.len())?;
        for channel in &channels {
            channel.validate_for_schedule()?;
        }
        Ok(Self {
            time_slots,
            channels,
            availability: Some(availability),
            deferred,
        })
    }

    /// Clear the local schedule. A clear cannot be deferred and omits the
    /// availability blob as required by the schedule replacement semantics.
    pub fn clear() -> Self {
        Self {
            time_slots: [NAN_SCHED_NOT_AVAILABLE; 32],
            channels: Vec::new(),
            availability: None,
            deferred: false,
        }
    }

    pub fn is_clear(&self) -> bool {
        self.availability.is_none()
    }

    pub fn attributes(self) -> Vec<Nl80211Attr> {
        let mut attrs = vec![Nl80211Attr::NanTimeSlots(self.time_slots)];
        attrs.extend(
            self.channels
                .into_iter()
                .map(|channel| Nl80211Attr::NanChannel(channel.to_attrs())),
        );
        if let Some(v) = self.availability {
            attrs.push(Nl80211Attr::NanAvailability(v));
        }
        if self.deferred {
            attrs.push(Nl80211Attr::NanScheduleDeferred);
        }
        attrs
    }
}

/// Checked peer schedule request payload.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanPeerSchedule {
    peer: [u8; 6],
    committed_dw: u16,
    ulw: Option<Vec<u8>>,
    max_channel_switch_time: Option<u16>,
    full_schedule: Option<(u8, Vec<Nl80211NanChannel>, Vec<Nl80211NanPeerMap>)>,
}

impl Nl80211NanPeerSchedule {
    pub fn new(peer: [u8; 6], committed_dw: u16) -> Self {
        Self {
            peer,
            committed_dw,
            ulw: None,
            max_channel_switch_time: None,
            full_schedule: None,
        }
    }
    pub fn ulw(mut self, value: Vec<u8>) -> Result<Self, &'static str> {
        validate_ulw(&value)?;
        self.ulw = Some(value);
        Ok(self)
    }
    pub fn max_channel_switch_time(mut self, value: u16) -> Self {
        self.max_channel_switch_time = Some(value);
        self
    }
    pub fn full_schedule(
        mut self,
        sequence_id: u8,
        channels: Vec<Nl80211NanChannel>,
        maps: Vec<Nl80211NanPeerMap>,
    ) -> Result<Self, &'static str> {
        if channels.is_empty() {
            return Err("a full peer schedule requires at least one channel");
        }
        if maps.is_empty() || maps.len() > 2 {
            return Err("a full peer schedule requires one or two maps");
        }
        for channel in &channels {
            channel.validate_for_schedule()?;
        }
        let mut map_ids = HashSet::new();
        let mut referenced_channels = vec![false; channels.len()];
        for map in &maps {
            let ids: Vec<_> = map
                .attributes
                .iter()
                .filter_map(|attr| match attr {
                    Nl80211NanPeerMapAttr::MapId(id) => Some(*id),
                    _ => None,
                })
                .collect();
            let slots: Vec<_> = map
                .attributes
                .iter()
                .filter_map(|attr| match attr {
                    Nl80211NanPeerMapAttr::TimeSlots(slots) => Some(slots),
                    _ => None,
                })
                .collect();
            if ids.len() != 1 || slots.len() != 1 {
                return Err("each NAN peer map requires exactly one map ID and time-slot attribute");
            }
            if ids[0] > 15 {
                return Err("a NAN peer map ID must be at most 15");
            }
            if !map_ids.insert(ids[0]) {
                return Err("NAN peer map IDs must be distinct");
            }
            validate_slots(slots[0], channels.len())?;
            for slot in slots[0] {
                if *slot != NAN_SCHED_NOT_AVAILABLE {
                    referenced_channels[usize::from(*slot)] = true;
                }
            }
        }
        if referenced_channels.iter().any(|referenced| !referenced) {
            return Err("every NAN peer schedule channel must be referenced");
        }
        self.full_schedule = Some((sequence_id, channels, maps));
        Ok(self)
    }
    pub fn attributes(self) -> Vec<Nl80211Attr> {
        let mut attrs = vec![
            Nl80211Attr::Mac(self.peer),
            Nl80211Attr::NanCommittedDw(self.committed_dw),
        ];
        if let Some(v) = self.ulw {
            attrs.push(Nl80211Attr::NanUlw(v));
        }
        if let Some(v) = self.max_channel_switch_time {
            attrs.push(Nl80211Attr::NanMaxChannelSwitchTime(v));
        }
        if let Some((seq, channels, maps)) = self.full_schedule {
            attrs.push(Nl80211Attr::NanSequenceId(seq));
            attrs.extend(
                channels
                    .into_iter()
                    .map(|channel| Nl80211Attr::NanChannel(channel.to_attrs())),
            );
            attrs.push(Nl80211Attr::NanPeerMaps(maps));
        }
        attrs
    }
}

fn validate_slots(
    slots: &[u8; 32],
    channel_count: usize,
) -> Result<(), &'static str> {
    if slots.iter().any(|slot| {
        *slot != NAN_SCHED_NOT_AVAILABLE && usize::from(*slot) >= channel_count
    }) {
        Err("NAN time slot references a missing channel")
    } else {
        Ok(())
    }
}

fn validate_availability(value: &[u8]) -> Result<(), &'static str> {
    if value.len() < 3 || value[0] != 0x12 {
        return Err("NAN Availability must contain an attribute 0x12 header");
    }
    let payload_len = usize::from(u16::from_le_bytes([value[1], value[2]]));
    if payload_len != value.len() - 3 {
        return Err("NAN Availability length does not match its payload");
    }
    Ok(())
}

fn validate_ulw(value: &[u8]) -> Result<(), &'static str> {
    let mut remaining = value;
    while !remaining.is_empty() {
        if remaining.len() < 3 || remaining[0] != 0x17 {
            return Err("NAN ULW must contain complete attribute 0x17 headers");
        }
        let payload_len =
            usize::from(u16::from_le_bytes([remaining[1], remaining[2]]));
        if !matches!(payload_len, 16 | 18 | 21 | 23)
            || remaining.len() < payload_len + 3
        {
            return Err("NAN ULW has an invalid attribute length");
        }
        remaining = &remaining[payload_len + 3..];
    }
    Ok(())
}
