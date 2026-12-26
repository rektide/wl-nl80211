// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use futures_util::TryStreamExt;
use netlink_packet_generic::GenlMessage;

use crate::handle::nl80211_execute;
use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle, Nl80211Message,
};
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};

/// Request for creating a new 802.11 interface.
#[derive(Debug, Clone)]
pub struct Nl80211InterfaceNewRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211InterfaceNewRequest {
    /// Create a new Add request.
    ///
    /// See <https://github.com/torvalds/linux/blob/v6.17/include/uapi/linux/nl80211.h#L374> for
    /// required attributes.
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self { handle, attributes }
    }

    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let mut replies = self.execute_with_reply().await;
        while replies.try_next().await?.is_some() {}
        Ok(())
    }

    /// Send `NEW_INTERFACE`, retaining replies such as the assigned WDEV.
    /// A missing reply does not establish that no interface was created.
    pub async fn execute_with_reply(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self { handle, attributes } = self;

        nl80211_execute(
            &handle,
            Nl80211Message::new(Nl80211Command::NewInterface, attributes),
            NLM_F_REQUEST | NLM_F_ACK,
        )
        .await
    }
}
