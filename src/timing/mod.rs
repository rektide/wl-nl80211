// SPDX-License-Identifier: MIT

//! Generic Wi-Fi management-frame timing controls, not a NAN-only API.
//!
//! `SET_HW_TIMESTAMP` controls TM/FTM frame and ACK timestamping. It does not
//! enable socket timestamps for ordinary data packets, expose a PHC, initiate
//! ranging, or register the calling socket to receive management frames.
//!
//! AUTHORITY for this timing domain: `torvalds/linux` at
//! `df2908090cda368b01ff43709f51890076c56157` (observed trunk 2026-09-06):
//! [UAPI](https://github.com/torvalds/linux/blob/df2908090cda368b01ff43709f51890076c56157/include/uapi/linux/nl80211.h)
//! and [handler/policy](https://github.com/torvalds/linux/blob/df2908090cda368b01ff43709f51890076c56157/net/wireless/nl80211.c).
//! Header lines 1324-1332, 2928-2953 define the command and timestamp
//! semantics; handler lines 19227-19248, policy line 1053, pre-doit lines
//! 19482-19511, and operation lines 20570-20575 define request validation. The
//! local `66498c75b4f8017f62d720d9b59675bdf3abce91` baseline has the same
//! contract. This is a separate timing authority; it does not re-pin the NAN
//! domain or its existing event fixtures.

mod handle;
mod hw_timestamp;
pub use netlink_packet_nl80211::pmsr;

pub use self::handle::Nl80211TimingHandle;
pub use self::hw_timestamp::{Nl80211HwTimestamp, Nl80211HwTimestampRequest};
pub use self::pmsr::{
    Nl80211PmsrAttr, Nl80211PmsrFtmAntennaCount, Nl80211PmsrFtmCapabilityAttr,
    Nl80211PmsrFtmRangingTypeCapabilityAttr, Nl80211PmsrFtmRoleCapabilityAttr,
    Nl80211PmsrTypeCapabilities,
};
