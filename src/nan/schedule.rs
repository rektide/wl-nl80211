// SPDX-License-Identifier: MIT

use std::{collections::HashSet, num::NonZeroU8};

use netlink_packet_core::{
    parse_u8, DecodeError, DefaultNla, Emitable, ErrorContext, Nla, NlaBuffer,
    Parseable, NLA_F_NESTED,
};

use crate::{Nl80211Attr, Nl80211ChannelWidth};

use super::{exact, parse_nlas};

pub const NAN_SCHED_NOT_AVAILABLE: u8 = 0xff;

/// A checked NAN channel definition carried by repeated `NAN_CHANNEL` attrs.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanChannel {
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211NanChannel {
    pub fn new(
        frequency_mhz: u32,
        width: Nl80211ChannelWidth,
        channel_entry: [u8; 6],
        rx_nss: NonZeroU8,
    ) -> Self {
        Self {
            attributes: vec![
                Nl80211Attr::WiphyFreq(frequency_mhz),
                Nl80211Attr::ChannelWidth(width),
                Nl80211Attr::NanChannelEntry(channel_entry),
                Nl80211Attr::NanRxNss(rx_nss.get()),
            ],
        }
    }

    pub fn center_frequency1(mut self, frequency_mhz: u32) -> Self {
        self.attributes
            .push(Nl80211Attr::CenterFreq1(frequency_mhz));
        self
    }

    pub fn center_frequency2(mut self, frequency_mhz: u32) -> Self {
        self.attributes
            .push(Nl80211Attr::CenterFreq2(frequency_mhz));
        self
    }

    /// Accept a decoded channel while rejecting known attributes that are not
    /// valid channel-definition children. Unknown attributes remain lossless.
    pub fn try_from_raw_attributes(
        attributes: Vec<Nl80211Attr>,
    ) -> Result<Self, &'static str> {
        if attributes.iter().all(|attr| {
            matches!(
                attr,
                Nl80211Attr::WiphyFreq(_)
                    | Nl80211Attr::WiphyFreqOffset(_)
                    | Nl80211Attr::ChannelWidth(_)
                    | Nl80211Attr::CenterFreq1(_)
                    | Nl80211Attr::CenterFreq2(_)
                    | Nl80211Attr::NanChannelEntry(_)
                    | Nl80211Attr::NanRxNss(_)
                    | Nl80211Attr::Other(_)
            )
        }) {
            Ok(Self { attributes })
        } else {
            Err("NAN channel contains an attribute unrelated to a channel definition")
        }
    }

    pub fn into_attributes(self) -> Vec<Nl80211Attr> {
        self.attributes
    }

    pub fn attributes(&self) -> &[Nl80211Attr] {
        &self.attributes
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
                .map(|c| Nl80211Attr::NanChannel(c.into_attributes())),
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
                    .map(|c| Nl80211Attr::NanChannel(c.into_attributes())),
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
