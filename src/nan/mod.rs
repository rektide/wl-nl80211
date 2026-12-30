// SPDX-License-Identifier: MIT

// Linux Wi-Fi NAN (Neighbor Awareness Networking, marketed as Wi-Fi Aware)
// support: capabilities, cluster configuration, schedules, the legacy
// offloaded Discovery Engine functions, request builders and events.
//
// This module models the nl80211 UAPI only; Wi-Fi Aware protocol policy
// (SDF encoding, service matching, NDP negotiation) belongs above it.

mod capability;
pub(crate) mod channel;
mod config;
mod event;
pub(crate) mod function;
pub(crate) mod handle;
pub(crate) mod schedule;

pub use self::capability::{Nl80211NanCapabilities,
    Nl80211NanPhyCapabilities};
pub use self::channel::{
    Nl80211NanChannel, NL80211_NAN_SCHED_NOT_AVAIL_SLOT,
};
pub use self::config::{Nl80211NanBandConfig, Nl80211NanConfig};
pub use self::event::{Nl80211FrameEvent, Nl80211FrameTxStatus,
    Nl80211NanEvent};
pub use self::function::{
    Nl80211NanFunction, Nl80211NanFunctionType, Nl80211NanMatch,
    Nl80211NanMatchFilter, Nl80211NanPublishType, Nl80211NanSrf,
    Nl80211NanTermReason, NL80211_NAN_FUNC_SERVICE_ID_LEN,
};
pub use self::handle::{
    Nl80211NanChangeConfig, Nl80211NanHandle, Nl80211NanRequest,
    Nl80211NanStart,
};
pub use self::schedule::{
    Nl80211NanLocalSchedule, Nl80211NanPeerMap, Nl80211NanPeerSchedule,
    Nl80211NanTimeSlots,
};
pub(crate) use self::function::Nl80211NanFuncNla;
pub(crate) use self::schedule::Nl80211NanPeerMapNla;

use netlink_packet_core::{Emitable, Nla, NLA_F_NESTED};

/// One entry of a kernel nested array (`NLA_POLICY_NESTED_ARRAY`): the
/// entry kind is `(index + 1)` optionally flagged `NLA_F_NESTED` and its
/// payload delegates to the wrapped attribute list.
///
/// The kernel indexes entries by their type value and ignores it otherwise,
/// mirroring how scheduled-scan match sets are encoded.
pub(crate) struct NanArrayEntry<T> {
    index: u16,
    attrs: Vec<T>,
}

impl<T: Nla> Nla for NanArrayEntry<T> {
    fn value_len(&self) -> usize {
        self.attrs.as_slice().buffer_len()
    }

    fn kind(&self) -> u16 {
        NLA_F_NESTED | (self.index + 1)
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        self.attrs.as_slice().emit(buffer)
    }
}

/// Payload of a repeated nested-array attribute: every element of `items`
/// becomes an indexed [`NanArrayEntry`].
pub(crate) struct NanArray<T> {
    items: Vec<Vec<T>>,
}

impl<T> From<&[Vec<T>]> for NanArray<T>
where
    T: Clone,
{
    fn from(items: &[Vec<T>]) -> Self {
        Self { items: items.to_vec() }
    }
}

impl<T> Emitable for NanArray<T>
where
    T: Nla + Clone,
{
    fn buffer_len(&self) -> usize {
        self.items
            .iter()
            .enumerate()
            .map(|(i, attrs)| {
                let entry = NanArrayEntry::<T> {
                    index: i as u16,
                    attrs: attrs.clone(),
                };
                entry.buffer_len()
            })
            .sum()
    }

    fn emit(&self, buffer: &mut [u8]) {
        let mut offset = 0;
        for (i, attrs) in self.items.iter().enumerate() {
            let entry = NanArrayEntry::<T> {
                index: i as u16,
                attrs: attrs.clone(),
            };
            entry.emit(&mut buffer[offset..]);
            offset += entry.buffer_len();
        }
    }
}
