// SPDX-License-Identifier: MIT

use crate::Nl80211Attr;

/// Exactly one identity used to address an nl80211 interface.
///
/// Netdev-backed interfaces can be addressed by interface index. Wireless
/// interfaces without a netdev, including P2P-device interfaces, are addressed
/// by wireless-device identifier (`wdev`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum Nl80211InterfaceId {
    /// `NL80211_ATTR_IFINDEX`.
    IfIndex(u32),
    /// `NL80211_ATTR_WDEV`.
    Wdev(u64),
}

impl Nl80211InterfaceId {
    /// Return the interface index when this is an [`IfIndex`](Self::IfIndex).
    pub const fn if_index(self) -> Option<u32> {
        match self {
            Self::IfIndex(value) => Some(value),
            Self::Wdev(_) => None,
        }
    }

    /// Return the wireless-device identifier when this is a
    /// [`Wdev`](Self::Wdev).
    pub const fn wdev(self) -> Option<u64> {
        match self {
            Self::IfIndex(_) => None,
            Self::Wdev(value) => Some(value),
        }
    }

    /// Convert this identity into its single identifying nl80211 attribute.
    pub fn into_attr(self) -> Nl80211Attr {
        self.into()
    }
}

impl From<u32> for Nl80211InterfaceId {
    fn from(value: u32) -> Self {
        Self::IfIndex(value)
    }
}

impl From<Nl80211InterfaceId> for Nl80211Attr {
    fn from(id: Nl80211InterfaceId) -> Self {
        match id {
            Nl80211InterfaceId::IfIndex(if_index) => Self::IfIndex(if_index),
            Nl80211InterfaceId::Wdev(wdev) => Self::Wdev(wdev),
        }
    }
}
