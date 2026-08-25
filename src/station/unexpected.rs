// SPDX-License-Identifier: MIT

use futures::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    nl80211_execute, Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle,
    Nl80211Message,
};

/// Socket-scoped subscription to unexpected frames on an AP, GO, or NAN_DATA
/// interface. There is no unsubscribe command; close the owning netlink socket
/// to remove the subscription.
pub struct Nl80211UnexpectedFrameRequest {
    handle: Nl80211Handle,
    if_index: u32,
}

impl Nl80211UnexpectedFrameRequest {
    pub(crate) fn new(handle: Nl80211Handle, if_index: u32) -> Self {
        Self { handle, if_index }
    }

    /// Build the exact subscription message without sending it.
    pub fn message(if_index: u32) -> Nl80211Message {
        unexpected_frame_message(if_index)
    }

    #[cfg(test)]
    pub(crate) fn header_flags() -> u16 {
        NLM_F_REQUEST | NLM_F_ACK
    }

    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self {
            mut handle,
            if_index,
        } = self;
        nl80211_execute(
            &mut handle,
            unexpected_frame_message(if_index),
            NLM_F_REQUEST | NLM_F_ACK,
        )
        .await
    }
}

pub(crate) fn unexpected_frame_message(if_index: u32) -> Nl80211Message {
    Nl80211Message {
        cmd: Nl80211Command::UnexpectedFrame,
        attributes: vec![Nl80211Attr::IfIndex(if_index)],
    }
}
