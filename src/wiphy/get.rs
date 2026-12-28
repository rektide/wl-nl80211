// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use futures_util::TryStreamExt;
use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle, Nl80211Message,
    Nl80211WiphyParsed, nl80211_execute,
};

#[derive(Debug, Clone)]
pub struct Nl80211WiphyGetRequest {
    handle: Nl80211Handle,
    filter: Option<Nl80211Attr>,
}

impl Nl80211WiphyGetRequest {
    pub(crate) fn new(handle: Nl80211Handle) -> Self {
        Nl80211WiphyGetRequest {
            handle,
            filter: None,
        }
    }

    /// Filter the dump to the wiphy with this wiphy index
    /// (`NL80211_ATTR_WIPHY`).
    ///
    /// Replaces any previously set filter.
    pub fn wiphy_index(mut self, wiphy_index: u32) -> Self {
        self.filter = Some(Nl80211Attr::Wiphy(wiphy_index));
        self
    }

    /// Filter the dump to the wiphy owning the interface with this interface
    /// index (`NL80211_ATTR_IFINDEX`).
    ///
    /// Replaces any previously set filter.
    pub fn if_index(mut self, if_index: u32) -> Self {
        self.filter = Some(Nl80211Attr::IfIndex(if_index));
        self
    }

    /// Filter the dump to the wiphy owning the wireless device with this wdev
    /// identifier (`NL80211_ATTR_WDEV`).
    ///
    /// Replaces any previously set filter.
    pub fn wdev(mut self, wdev: u64) -> Self {
        self.filter = Some(Nl80211Attr::Wdev(wdev));
        self
    }

    /// Build the raw `NL80211_CMD_GET_WIPHY` split-dump request message
    /// (`NLM_F_REQUEST | NLM_F_DUMP`) for use with [`Nl80211Handle::request`]
    /// or [`Nl80211Handle::request_dump_receipt`].
    pub fn to_netlink_message(
        &self,
    ) -> NetlinkMessage<GenlMessage<Nl80211Message>> {
        let mut attributes = vec![Nl80211Attr::SplitWiphyDump];
        if let Some(f) = &self.filter {
            attributes.push(f.clone());
        }
        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::GetWiphy, attributes);
        let mut nl_msg =
            NetlinkMessage::from(GenlMessage::from_payload(nl80211_msg));
        nl_msg.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        nl_msg
    }

    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Nl80211WiphyGetRequest { handle, filter } = self;

        let mut attributes = vec![Nl80211Attr::SplitWiphyDump];

        if let Some(f) = filter {
            attributes.push(f);
        }

        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::GetWiphy, attributes);

        let flags = NLM_F_REQUEST | NLM_F_DUMP;

        nl80211_execute(&handle, nl80211_msg, flags).await
    }

    /// Execute the request and coalesce split wiphy dump chunks into one
    /// [`Nl80211WiphyParsed`] per wiphy.
    ///
    /// Note that coalescing split chunks alone does **not** certify dump
    /// completion: this convenience method strips outer netlink headers and
    /// does not check `NLM_F_DUMP_INTR`, an explicit matching `NLMSG_DONE`, or
    /// silent stream EOF. When dump completeness matters, use
    /// [`Self::to_netlink_message`] with
    /// [`Nl80211Handle::request_dump_receipt`] (or
    /// [`collect_dump_receipt_supervised`](crate::collect_dump_receipt_supervised))
    /// on a dedicated connection configured with
    /// [`enable_receipt_forwarding`](crate::enable_receipt_forwarding), and
    /// coalesce the certified receipt's messages afterwards.
    pub async fn execute_parsed(
        self,
    ) -> Result<Vec<Nl80211WiphyParsed>, Nl80211Error> {
        let mut stream = self.execute().await;
        let mut messages = Vec::new();
        while let Some(msg) = stream.try_next().await? {
            messages.push(msg.payload);
        }
        Ok(Nl80211WiphyParsed::coalesce_messages(messages))
    }
}
