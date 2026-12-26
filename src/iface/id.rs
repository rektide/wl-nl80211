// SPDX-License-Identifier: MIT

use crate::{Nl80211Attr, Nl80211Error};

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
    /// Convert the interface target to its identifying attribute.
    pub fn into_attr(self) -> Nl80211Attr {
        self.into()
    }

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

    /// Validate and extract exactly one interface identity from an attribute
    /// list.
    ///
    /// Duplicate identities, mixed IFINDEX/WDEV identities, and a missing
    /// identity are rejected. Management-frame send paths call this validation
    /// immediately before submitting a request, so it remains authoritative
    /// even when generic builder mutation or an arbitrary attribute vector was
    /// used.
    pub fn try_from_attributes(
        attributes: &[Nl80211Attr],
    ) -> Result<Self, Nl80211Error> {
        let mut identity = None;
        let mut if_index_count = 0;
        let mut wdev_count = 0;

        for attribute in attributes {
            match attribute {
                Nl80211Attr::IfIndex(value) => {
                    if_index_count += 1;
                    identity = Some(Self::IfIndex(*value));
                }
                Nl80211Attr::Wdev(value) => {
                    wdev_count += 1;
                    identity = Some(Self::Wdev(*value));
                }
                _ => {}
            }
        }

        if if_index_count + wdev_count == 1 {
            if let Some(identity) = identity {
                return Ok(identity);
            }
        }
        Err(Nl80211Error::invalid_input(format!(
            "expected exactly one interface target (IFINDEX count: {if_index_count}, WDEV count: {wdev_count})"
        )))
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
