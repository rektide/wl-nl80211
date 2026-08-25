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

use std::ops::Deref;

use netlink_packet_core::{
    parse_u8, DecodeError, DefaultNla, ErrorContext, Nla, NlaBuffer,
    NlasIterator, Parseable,
};

use crate::{
    mac::ETH_ALEN,
    nan::{Nl80211NanChannel, NL80211_NAN_SCHED_NOT_AVAIL_SLOT},
};

pub(crate) const NL80211_NAN_SCHED_NUM_TIME_SLOTS: usize = 32;

// enum nl80211_nan_peer_map_attrs.
const NL80211_NAN_PEER_MAP_ATTR_MAP_ID: u16 = 0;
const NL80211_NAN_PEER_MAP_ATTR_TIME_SLOTS: u16 = 1;

/// The fixed-width `NL80211_ATTR_NAN_TIME_SLOTS` schedule map: exactly 32
/// slots of 16 TUs each (512 TU total). Every byte maps one slot to the
/// index of the `NL80211_ATTR_NAN_CHANNEL` attribute it operates on, or
/// [`NL80211_NAN_SCHED_NOT_AVAIL_SLOT`] when unscheduled.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanTimeSlots(pub [u8; NL80211_NAN_SCHED_NUM_TIME_SLOTS]);

impl Default for Nl80211NanTimeSlots {
    fn default() -> Self {
        Self([NL80211_NAN_SCHED_NOT_AVAIL_SLOT;
            NL80211_NAN_SCHED_NUM_TIME_SLOTS])
    }
}

impl Deref for Nl80211NanTimeSlots {
    type Target = [u8; NL80211_NAN_SCHED_NUM_TIME_SLOTS];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Nl80211NanTimeSlots {
    pub(crate) const LENGTH: usize = NL80211_NAN_SCHED_NUM_TIME_SLOTS;

    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        if payload.len() != Self::LENGTH {
            return Err(format!(
                "Invalid length of NL80211_ATTR_NAN_TIME_SLOTS, expected \
                 length {} got {payload:?}",
                Self::LENGTH
            )
            .into());
        }
        let mut slots = [0u8; NL80211_NAN_SCHED_NUM_TIME_SLOTS];
        slots.copy_from_slice(payload);
        Ok(Self(slots))
    }

    /// Every used slot must reference a supplied channel; this mirrors the
    /// kernel-side check so obviously invalid requests fail before being
    /// sent. Channel indexes count from zero in the order the
    /// `NL80211_ATTR_NAN_CHANNEL` attributes appear.
    pub(crate) fn validate(
        &self,
        n_channels: usize,
    ) -> Result<(), DecodeError> {
        for (slot, channel_index) in self.0.iter().enumerate() {
            if *channel_index == NL80211_NAN_SCHED_NOT_AVAIL_SLOT {
                continue;
            }
            if (*channel_index as usize) >= n_channels {
                return Err(format!(
                    "Invalid NL80211_ATTR_NAN_TIME_SLOTS: slot {slot} \
                     references channel {channel_index} but only \
                     {n_channels} channels are defined"
                )
                .into());
            }
        }
        Ok(())
    }
}

/// Child attribute of `NL80211_ATTR_NAN_PEER_MAPS`
/// (enum nl80211_nan_peer_map_attrs).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Nl80211NanPeerMapNla {
    /// `NL80211_NAN_PEER_MAP_ATTR_MAP_ID`: identifies the peer map within
    /// the schedule (u8, kernel accepts at most 15).
    MapId(u8),
    /// `NL80211_NAN_PEER_MAP_ATTR_TIME_SLOTS`: the 32-slot availability
    /// map.
    TimeSlots(Nl80211NanTimeSlots),
    Other(DefaultNla),
}

impl Nla for Nl80211NanPeerMapNla {
    fn value_len(&self) -> usize {
        match self {
            Self::MapId(_) => 1,
            Self::TimeSlots(_) => Nl80211NanTimeSlots::LENGTH,
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        match self {
            Self::MapId(_) => NL80211_NAN_PEER_MAP_ATTR_MAP_ID,
            Self::TimeSlots(_) => NL80211_NAN_PEER_MAP_ATTR_TIME_SLOTS,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::MapId(d) => buffer[0] = *d,
            Self::TimeSlots(d) => buffer[..d.0.len()].copy_from_slice(&d.0),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanPeerMapNla
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NL80211_NAN_PEER_MAP_ATTR_MAP_ID => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_PEER_MAP_ATTR_MAP_ID value \
                     {payload:?}"
                );
                Self::MapId(parse_u8(payload).context(err_msg)?)
            }
            NL80211_NAN_PEER_MAP_ATTR_TIME_SLOTS => {
                Self::TimeSlots(Nl80211NanTimeSlots::parse(payload)?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

/// One entry of the `NL80211_ATTR_NAN_PEER_MAPS` nested array: a peer
/// schedule map with an ID and a 32-slot availability map. A peer schedule
/// carries at least one map (the kernel accepts up to two); different maps
/// must not contain compatible channels.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanPeerMap {
    /// `NL80211_NAN_PEER_MAP_ATTR_MAP_ID`.
    pub map_id: Option<u8>,
    /// `NL80211_NAN_PEER_MAP_ATTR_TIME_SLOTS`.
    pub time_slots: Option<Nl80211NanTimeSlots>,
    /// Unknown / unmodelled attributes, preserved on decode and emitted
    /// back so future kernel additions round-trip.
    pub other: Vec<DefaultNla>,
}

impl From<&Nl80211NanPeerMap> for Vec<Nl80211NanPeerMapNla> {
    fn from(value: &Nl80211NanPeerMap) -> Self {
        let mut ret = Vec::new();
        if let Some(map_id) = value.map_id {
            ret.push(Nl80211NanPeerMapNla::MapId(map_id));
        }
        if let Some(time_slots) = &value.time_slots {
            ret.push(Nl80211NanPeerMapNla::TimeSlots(time_slots.clone()));
        }
        ret.extend(
            value
                .other
                .iter()
                .map(|nla| Nl80211NanPeerMapNla::Other(nla.clone())),
        );
        ret
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanPeerMap
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(buf.value()) {
            let nla =
                &nla.context("Invalid NL80211_ATTR_NAN_PEER_MAPS")?;
            match Nl80211NanPeerMapNla::parse(nla)? {
                Nl80211NanPeerMapNla::MapId(v) => ret.map_id = Some(v),
                Nl80211NanPeerMapNla::TimeSlots(v) => {
                    ret.time_slots = Some(v)
                }
                Nl80211NanPeerMapNla::Other(nla) => ret.other.push(nla),
            }
        }
        Ok(ret)
    }
}

/// The local NAN schedule, sent with
/// [`Nl80211Command::NanSetLocalSched`](crate::Nl80211Command::NanSetLocalSched).
///
/// The kernel requires `NL80211_ATTR_NAN_TIME_SLOTS`; clearing the schedule
/// means sending only that attribute (no channels, no availability blob)
/// without [`deferred`](Self::deferred). With a nonempty schedule the
/// availability blob is mandatory and every used slot must index a
/// supplied channel.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanLocalSchedule {
    /// `NL80211_ATTR_NAN_TIME_SLOTS`: which slot operates on which
    /// NAN channel.
    pub time_slots: Nl80211NanTimeSlots,
    /// `NL80211_ATTR_NAN_CHANNEL`: the referenced channel definitions, in
    /// order (the slot values index into this list).
    pub channels: Vec<Nl80211NanChannel>,
    /// `NL80211_ATTR_NAN_AVAIL_BLOB`: raw NAN Availability attribute
    /// (including its header, per Wi-Fi Aware specification Table 93),
    /// published by the device in Schedule Update NAFs.
    pub avail_blob: Option<Vec<u8>>,
    /// `NL80211_ATTR_NAN_SCHED_DEFERRED`: announce the update to peers and
    /// switch at the right time instead of applying immediately.
    pub deferred: bool,
}

impl Nl80211NanLocalSchedule {
    /// Validate cross-field rules the kernel enforces: a nonempty schedule
    /// requires the availability blob and channel indexes that resolve.
    ///
    /// An empty schedule (all [`NOT_AVAIL`](NL80211_NAN_SCHED_NOT_AVAIL_SLOT)
    /// slots) omits the availability blob and cannot be deferred.
    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        let empty = self
            .time_slots
            .iter()
            .all(|slot| *slot == NL80211_NAN_SCHED_NOT_AVAIL_SLOT);
        if empty {
            if self.deferred {
                return Err("An empty local NAN schedule cannot be deferred"
                    .into());
            }
            return Ok(());
        }
        if self.avail_blob.is_none() {
            return Err(
                "A nonempty local NAN schedule requires NL80211_ATTR_\
                 NAN_AVAIL_BLOB"
                    .into(),
            );
        }
        self.time_slots.validate(self.channels.len())
    }
}

/// A peer's NAN schedule, sent with
/// [`Nl80211Command::NanSetPeerSched`](crate::Nl80211Command::NanSetPeerSched).
///
/// The peer NMI MAC address and the committed discovery window are always
/// required. The full schedule tuple (`seq_id` + `channels` +
/// `peer_maps`) is optional but atomic: providing any one requires all
/// three, and it completely replaces the previous schedule.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanPeerSchedule {
    /// `NL80211_ATTR_MAC`: the peer NMI address.
    pub peer_mac: Option<[u8; ETH_ALEN]>,
    /// `NL80211_ATTR_NAN_COMMITTED_DW`: committed DW as published by the
    /// peer (Wi-Fi Aware specification Table 80).
    pub committed_dw: Option<u16>,
    /// `NL80211_ATTR_NAN_SEQ_ID`: sequence ID of the schedule; the device
    /// follows newer schedules announced by the peer.
    pub seq_id: Option<u8>,
    /// `NL80211_ATTR_NAN_CHANNEL`: the peer's channel definitions. Each
    /// must be compatible with at least one local channel.
    pub channels: Vec<Nl80211NanChannel>,
    /// `NL80211_ATTR_NAN_PEER_MAPS`: the peer's schedule maps (one or
    /// two).
    pub peer_maps: Vec<Nl80211NanPeerMap>,
    /// `NL80211_ATTR_NAN_ULW`: initial ULW(s) as published by the peer
    /// (raw Wi-Fi Aware Unaligned Schedule attribute bytes, Table 109),
    /// configured before the device starts tracking the peer.
    pub ulw: Option<Vec<u8>>,
    /// `NL80211_ATTR_NAN_MAX_CHAN_SWITCH_TIME`: maximum channel switch
    /// time in microseconds (u16).
    pub max_chan_switch_time: Option<u16>,
    /// Unknown / unmodelled top-level attributes retained on decode.
    pub other: Vec<DefaultNla>,
}

impl Nl80211NanPeerSchedule {
    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        if self.peer_mac.is_none() || self.committed_dw.is_none() {
            return Err(
                "A peer NAN schedule requires the peer NMI MAC address \
                 and the committed DW"
                    .into(),
            );
        }
        let has_seq = self.seq_id.is_some();
        let has_channels = !self.channels.is_empty();
        let has_maps = !self.peer_maps.is_empty();
        if has_seq || has_channels || has_maps {
            if !(has_seq && has_channels && has_maps) {
                return Err(
                    "The full peer NAN schedule requires NL80211_ATTR_\
                     NAN_SEQ_ID, NL80211_ATTR_NAN_CHANNEL and \
                     NL80211_ATTR_NAN_PEER_MAPS together"
                        .into(),
                );
            }
            if self.peer_maps.len() > 2 {
                return Err(format!(
                    "At most two peer NAN schedule maps are allowed, got \
                     {}",
                    self.peer_maps.len()
                )
                .into());
            }
            for channel in &self.channels {
                if channel.entry.is_none() || channel.rx_nss.is_none() {
                    return Err(
                        "Every NAN channel of a schedule requires \
                         NL80211_ATTR_NAN_CHANNEL_ENTRY and \
                         NL80211_ATTR_NAN_RX_NSS"
                            .into(),
                    );
                }
            }
            for map in &self.peer_maps {
                if let Some(slots) = &map.time_slots {
                    slots.validate(self.channels.len())?;
                } else {
                    return Err(
                        "A peer NAN schedule map requires \
                         NL80211_ATTR_NAN_PEER_MAP_ATTR_TIME_SLOTS"
                            .into(),
                    );
                }
                if map.map_id.is_none() {
                    return Err(
                        "A peer NAN schedule map requires \
                         NL80211_NAN_PEER_MAP_ATTR_MAP_ID"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }
}
