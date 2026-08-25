// SPDX-License-Identifier: MIT

use crate::Nl80211Attr;

/// Identity of an nl80211 interface.
///
/// Netdev-backed interfaces are addressed by an interface index, while
/// non-netdev interfaces such as NAN management interfaces are addressed by a
/// wireless-device identifier.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Nl80211InterfaceId {
    IfIndex(u32),
    Wdev(u64),
}

impl Nl80211InterfaceId {
    /// Convert this identity into its single identifying nl80211 attribute.
    pub fn into_attr(self) -> Nl80211Attr {
        self.into()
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
