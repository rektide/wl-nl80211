// SPDX-License-Identifier: MIT

use futures::TryStream;
use netlink_packet_core::{Nla, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    nl80211_execute, Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command,
    Nl80211Error, Nl80211Handle, Nl80211InterfaceId, Nl80211Message,
};

/// Attributes for `NL80211_CMD_SET_HW_TIMESTAMP` (TM/FTM frames and ACKs).
///
/// The target must resolve to an up, netdev-backed interface. Both IFINDEX and
/// WDEV addressing work, but a non-netdev NAN management interface does not.
/// Execution requires network-administration permission in the relevant user
/// namespace. Capability and peer-limit checks belong to the kernel/driver.
///
/// Omitting the peer selects all peers, including individually enabled peers.
/// The kernel accepts that form only when `MaxHwTimestampPeers` is `0xffff`,
/// for both enable and disable. A finite limit requires a peer MAC address.
/// This configuration is not socket-owned or exclusive; dropping a request or
/// handle does not disable it. Coordinate changes with other applications.
#[derive(Debug)]
pub struct Nl80211HwTimestamp;

impl Nl80211HwTimestamp {
    /// Select a netdev by interface index and explicitly enable or disable
    /// timestamping. Defaults to all peers; use `.peer(Some(mac))` for one.
    pub fn new(if_index: u32, enabled: bool) -> Nl80211AttrsBuilder<Self> {
        Self::for_interface(Nl80211InterfaceId::IfIndex(if_index), enabled)
    }

    /// Select an interface by IFINDEX or WDEV. WDEV must still identify a
    /// netdev-backed interface; it is not permission to target a NAN NMI.
    pub fn for_interface(
        interface: Nl80211InterfaceId,
        enabled: bool,
    ) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new()
            .interface_id(interface)
            .enabled(enabled)
    }
}

impl Nl80211AttrsBuilder<Nl80211HwTimestamp> {
    /// `Some(mac)` selects one peer; `None` removes the MAC attribute and
    /// selects all peers. There is no broadcast-MAC sentinel for all peers.
    pub fn peer(self, peer: Option<[u8; 6]>) -> Self {
        match peer {
            Some(mac) => self.replace(Nl80211Attr::Mac(mac)),
            None => self.remove(Nl80211Attr::Mac([0; 6]).kind()),
        }
    }

    /// Enable with a zero-length flag; disable by omitting that attribute.
    /// No boolean payload is ever emitted, including for `false`.
    pub fn enabled(self, enabled: bool) -> Self {
        if enabled {
            self.replace(Nl80211Attr::HwTimestampEnabled)
        } else {
            self.remove(Nl80211Attr::HwTimestampEnabled.kind())
        }
    }

    /// Construct the command without opening a socket or changing the radio.
    pub fn into_message(self) -> Nl80211Message {
        Nl80211Message {
            cmd: Nl80211Command::SetHwTimestamp,
            attributes: self.build(),
        }
    }
}

/// Executable timestamp-control request with permissive raw attributes.
#[derive(Debug)]
pub struct Nl80211HwTimestampRequest {
    handle: Nl80211Handle,
    message: Nl80211Message,
}

impl Nl80211HwTimestampRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self {
            handle,
            message: Nl80211Message {
                cmd: Nl80211Command::SetHwTimestamp,
                attributes,
            },
        }
    }

    pub fn message(&self) -> &Nl80211Message {
        &self.message
    }

    pub fn into_message(self) -> Nl80211Message {
        self.message
    }

    /// Send with REQUEST | ACK and consume the returned stream to completion
    /// to observe kernel errors. With the connection's default ACK handling,
    /// success is an empty stream, not a timestamp or an enabled-state reply.
    /// If the caller enables `connection.set_forward_ack(true)`, the shared
    /// request adapter instead reports a successful ACK as
    /// `Nl80211Error::NetlinkError` with `code == None`. Keep default ACK
    /// forwarding for this API; it does not implement an ACK-payload protocol.
    ///
    /// This does not register or transmit frames. Keep the connection's
    /// unsolicited receiver drained when using frame registrations on it;
    /// joining MLME multicast is not a substitute for per-socket registration.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self {
            mut handle,
            message,
        } = self;
        nl80211_execute(&mut handle, message, NLM_F_REQUEST | NLM_F_ACK).await
    }
}
