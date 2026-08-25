// SPDX-License-Identifier: MIT

use crate::{
    station::request::addressed_station_attributes, Nl80211Attr,
    Nl80211Command, Nl80211Handle, Nl80211InterfaceId,
    Nl80211StationGetRequest, Nl80211StationRequest,
    Nl80211UnexpectedFrameRequest,
};

pub struct Nl80211StationHandle(Nl80211Handle);

impl Nl80211StationHandle {
    pub fn new(handle: Nl80211Handle) -> Self {
        Nl80211StationHandle(handle)
    }

    /// Retrieve the stations
    /// (equivalent to `iw dev DEV station dump`)
    pub fn dump(&mut self, if_index: u32) -> Nl80211StationGetRequest {
        Nl80211StationGetRequest::new(self.0.clone(), if_index, None)
    }

    /// Send an arbitrary station command and attribute list.
    pub fn request(
        &mut self,
        command: Nl80211Command,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211StationRequest {
        Nl80211StationRequest::new(self.0.clone(), command, attributes)
    }

    pub fn add(
        &mut self,
        interface: Nl80211InterfaceId,
        peer: [u8; 6],
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211StationRequest {
        self.request(
            Nl80211Command::NewStation,
            addressed_station_attributes(interface, peer, attributes),
        )
    }

    pub fn set(
        &mut self,
        interface: Nl80211InterfaceId,
        peer: [u8; 6],
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211StationRequest {
        self.request(
            Nl80211Command::SetStation,
            addressed_station_attributes(interface, peer, attributes),
        )
    }

    pub fn delete(
        &mut self,
        interface: Nl80211InterfaceId,
        peer: [u8; 6],
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211StationRequest {
        self.request(
            Nl80211Command::DelStation,
            addressed_station_attributes(interface, peer, attributes),
        )
    }

    /// Subscribe this netlink socket to unexpected-frame events for an
    /// AP/GO/NAN_DATA netdev. Closing the socket is the only unsubscribe.
    pub fn subscribe_unexpected_frames(
        &mut self,
        if_index: u32,
    ) -> Nl80211UnexpectedFrameRequest {
        Nl80211UnexpectedFrameRequest::new(self.0.clone(), if_index)
    }
}
