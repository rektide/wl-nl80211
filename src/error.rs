// SPDX-License-Identifier: MIT

use thiserror::Error;

use netlink_packet_core::DecodeError;
use netlink_packet_core::{ErrorMessage, NetlinkMessage};
use netlink_packet_generic::GenlMessage;

use crate::Nl80211Message;

#[derive(Debug, Error)]
pub enum Nl80211Error {
    #[error("Received an unexpected message {0:?}")]
    UnexpectedMessage(NetlinkMessage<GenlMessage<Nl80211Message>>),

    #[error("Received a netlink error message {0}")]
    NetlinkError(ErrorMessage),

    #[error("A netlink request failed")]
    RequestFailed(String),

    #[error("Failed to decode netlink package: {0}")]
    DecodeFailed(DecodeError),

    /// A management-frame request did not contain exactly one interface
    /// identity attribute.
    #[error(
        "management-frame request requires exactly one interface target, \
         found {if_index_count} IFINDEX and {wdev_count} WDEV attributes"
    )]
    InvalidInterfaceTarget {
        /// Number of `NL80211_ATTR_IFINDEX` attributes found.
        if_index_count: usize,
        /// Number of `NL80211_ATTR_WDEV` attributes found.
        wdev_count: usize,
    },

    #[error("A bug in this crate")]
    Bug(String),
}
