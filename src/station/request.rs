// SPDX-License-Identifier: MIT

use futures::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    nl80211_execute, Ieee80211ElementHtCap, Ieee80211VhtCapability,
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle,
    Nl80211InterfaceId, Nl80211Message, Nl80211StationFlagUpdate,
    Nl80211StationFlags,
};

/// Raw NEW/SET/DEL station request.
///
/// This intentionally accepts arbitrary attributes for generic nl80211 use.
/// Prefer the NAN role builders when constructing a NAN station.
pub struct Nl80211StationRequest {
    handle: Nl80211Handle,
    command: Nl80211Command,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211StationRequest {
    pub fn new(
        handle: Nl80211Handle,
        command: Nl80211Command,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self {
            handle,
            command,
            attributes,
        }
    }

    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self {
            mut handle,
            command,
            attributes,
        } = self;
        nl80211_execute(
            &mut handle,
            Nl80211Message {
                cmd: command,
                attributes,
            },
            NLM_F_REQUEST | NLM_F_ACK,
        )
        .await
    }
}

fn station_attributes(
    interface: Nl80211InterfaceId,
    peer: [u8; 6],
    mut attributes: Vec<Nl80211Attr>,
) -> Vec<Nl80211Attr> {
    let mut result = vec![interface.into_attr(), Nl80211Attr::Mac(peer)];
    result.append(&mut attributes);
    result
}

fn nan_station_flags(wme: bool) -> Nl80211Attr {
    let mut flags =
        Nl80211StationFlags::Authenticated | Nl80211StationFlags::Associated;
    if wme {
        flags |= Nl80211StationFlags::Wme;
    }
    Nl80211Attr::StationFlags2(Nl80211StationFlagUpdate {
        mask: flags,
        set: flags,
    })
}

/// Checked attributes for a peer station attached to a NAN management
/// interface (NMI).
#[derive(Debug)]
pub struct Nl80211NanNmiStation {
    wdev: u64,
    peer: [u8; 6],
    ht: Option<Ieee80211ElementHtCap>,
    vht: Option<Ieee80211VhtCapability>,
    he: Option<Vec<u8>>,
}

impl Nl80211NanNmiStation {
    pub fn new(wdev: u64, peer: [u8; 6]) -> Self {
        Self {
            wdev,
            peer,
            ht: None,
            vht: None,
            he: None,
        }
    }

    pub fn ht_capability(mut self, capability: Ieee80211ElementHtCap) -> Self {
        self.ht = Some(capability);
        self
    }

    pub fn vht_capability(
        mut self,
        capability: Ieee80211VhtCapability,
    ) -> Self {
        self.vht = Some(capability);
        self
    }

    /// Set the 16..=54 byte HE capability body expected by
    /// `NL80211_ATTR_HE_CAPABILITY` (without an element ID or length).
    pub fn he_capability(
        mut self,
        capability: Vec<u8>,
    ) -> Result<Self, &'static str> {
        if !(16..=54).contains(&capability.len()) {
            return Err("HE station capability must be 16..=54 bytes");
        }
        self.he = Some(capability);
        Ok(self)
    }

    pub fn build(self) -> Vec<Nl80211Attr> {
        let mut attributes = vec![nan_station_flags(true)];
        if let Some(capability) = self.ht {
            attributes.push(Nl80211Attr::HtCapability(capability));
        }
        if let Some(capability) = self.vht {
            attributes.push(Nl80211Attr::VhtCap(capability));
        }
        if let Some(capability) = self.he {
            attributes.push(Nl80211Attr::HeCapability(capability));
        }
        station_attributes(
            Nl80211InterfaceId::Wdev(self.wdev),
            self.peer,
            attributes,
        )
    }
}

/// Checked attributes for a peer station attached to a NAN data interface
/// (NDI). PHY capabilities belong only on the corresponding NMI station.
#[derive(Debug)]
pub struct Nl80211NanNdiStation {
    if_index: u32,
    peer: [u8; 6],
    nmi_mac: [u8; 6],
}

impl Nl80211NanNdiStation {
    pub fn new(if_index: u32, peer: [u8; 6], nmi_mac: [u8; 6]) -> Self {
        Self {
            if_index,
            peer,
            nmi_mac,
        }
    }

    pub fn build(self) -> Vec<Nl80211Attr> {
        station_attributes(
            Nl80211InterfaceId::IfIndex(self.if_index),
            self.peer,
            vec![
                nan_station_flags(false),
                Nl80211Attr::NanNmiMac(self.nmi_mac),
            ],
        )
    }
}

pub(crate) fn addressed_station_attributes(
    interface: Nl80211InterfaceId,
    peer: [u8; 6],
    attributes: Vec<Nl80211Attr>,
) -> Vec<Nl80211Attr> {
    station_attributes(interface, peer, attributes)
}

/// Build a station lifecycle message without sending it.
pub fn station_message(
    command: Nl80211Command,
    interface: Nl80211InterfaceId,
    peer: [u8; 6],
    attributes: Vec<Nl80211Attr>,
) -> Nl80211Message {
    Nl80211Message {
        cmd: command,
        attributes: station_attributes(interface, peer, attributes),
    }
}
