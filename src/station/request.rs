// SPDX-License-Identifier: MIT

use futures::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    nl80211_execute, Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle,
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

fn nan_station_flags() -> Nl80211Attr {
    let flags =
        Nl80211StationFlags::Authenticated | Nl80211StationFlags::Associated;
    Nl80211Attr::StationFlags2(Nl80211StationFlagUpdate {
        mask: flags,
        set: flags,
    })
}

/// Checked attributes for a peer station attached to a NAN management
/// interface (NMI).
///
/// Current cfg80211 rejects a userspace WME flag for NAN, then cannot accept HE
/// or apply HT/VHT capabilities without WME. The checked shape therefore emits
/// only the station state accepted by current kernels. The typed capability
/// attributes remain available through the generic station request API for a
/// kernel that resolves that UAPI inconsistency.
#[derive(Debug)]
pub struct Nl80211NanNmiStation {
    wdev: u64,
    peer: [u8; 6],
}

impl Nl80211NanNmiStation {
    pub fn new(wdev: u64, peer: [u8; 6]) -> Self {
        Self { wdev, peer }
    }

    pub fn build(self) -> Vec<Nl80211Attr> {
        station_attributes(
            Nl80211InterfaceId::Wdev(self.wdev),
            self.peer,
            vec![nan_station_flags()],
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
            vec![nan_station_flags(), Nl80211Attr::NanNmiMac(self.nmi_mac)],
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
