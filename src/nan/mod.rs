// SPDX-License-Identifier: MIT

//! Neighbor Awareness Networking (NAN) nl80211 transport types.
//!
//! Devices advertising [`Nl80211NanCapabilitiesAttr::UserspaceDe`] expect the
//! discovery engine in userspace. On those devices the legacy
//! `ADD_NAN_FUNCTION` and `DEL_NAN_FUNCTION` commands are not used and normally
//! fail with `EOPNOTSUPP`; discovery frames are exchanged with the generic
//! nl80211 frame API instead. The legacy function API remains available for
//! devices that offload the discovery engine.
//!
//! NAN Availability and Unaligned Schedule (ULW) values remain opaque here.
//! For these blobs, checked request builders enforce only cfg80211's own
//! `nl80211_policy`: `NAN_AVAIL_BLOB` and `NAN_ULW` call
//! `validate_nan_avail_blob()` and
//! `validate_nan_ulw()` (net/wireless/nl80211.c:336-424,1084-1089, torvalds
//! 66498c75b4f8), which check attribute IDs, declared lengths, completeness,
//! and the accepted ULW lengths. Wi-Fi Aware field grammar and interpretation
//! belong in `nan-rs`, not this Linux ABI transport.

mod event;
mod handle;
mod request;

pub use self::event::{
    Nl80211NanChannelEvacEvent, Nl80211NanClusterJoinedEvent, Nl80211NanEvent,
    Nl80211NanEventSource, Nl80211NanFunctionTerminatedEvent,
    Nl80211NanMatchEvent, Nl80211NanNextDwEvent,
    Nl80211NanScheduleUpdateDoneEvent, Nl80211NanUlwUpdateEvent,
};
pub use self::handle::Nl80211NanHandle;
pub use self::request::{
    Nl80211NanAddFunction, Nl80211NanAddFunctionResponse,
    Nl80211NanChangeConfig, Nl80211NanRequest, Nl80211NanStart,
};
pub use netlink_packet_nl80211::{
    NAN_SCHED_NOT_AVAILABLE, Nl80211NanChannel, Nl80211NanLocalSchedule,
    Nl80211NanPeerMap, Nl80211NanPeerMapAttr, Nl80211NanPeerSchedule,
};
pub use netlink_packet_nl80211::{
    Nl80211NanBandConfig, Nl80211NanBandConfigAttr, Nl80211NanConfigAttr,
};
pub use netlink_packet_nl80211::{
    Nl80211NanCapabilities, Nl80211NanCapabilitiesAttr,
    Nl80211NanPhyCapabilities, Nl80211NanPhyCapabilitiesAttr,
};
pub use netlink_packet_nl80211::{
    Nl80211NanFunctionAttr, Nl80211NanFunctionTerminationReason,
    Nl80211NanFunctionType, Nl80211NanIndexedBytes, Nl80211NanIndexedMac,
    Nl80211NanMatchAttr, Nl80211NanPublishType,
    Nl80211NanServiceResponseFilter, Nl80211NanSrfAttr,
};
