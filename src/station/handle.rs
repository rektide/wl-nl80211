// SPDX-License-Identifier: MIT

use crate::{
    ETH_ALEN, Nl80211Attr, Nl80211Command, Nl80211Handle,
    Nl80211StationDumpRequest, Nl80211StationGetRequest, Nl80211StationRequest,
    Nl80211UnexpectedFrameRequest,
};

#[derive(Debug, Clone)]
pub struct Nl80211StationHandle(Nl80211Handle);

impl Nl80211StationHandle {
    pub fn new(handle: Nl80211Handle) -> Self {
        Nl80211StationHandle(handle)
    }

    /// Retrieve all stations
    /// (equivalent to `iw dev DEV station dump`)
    pub fn dump(&self, if_index: u32) -> Nl80211StationDumpRequest {
        Nl80211StationDumpRequest::new(self.0.clone(), if_index)
    }

    /// Retrieve one station by MAC address
    /// (equivalent to `iw dev DEV station get MAC`)
    pub fn get(
        &self,
        if_index: u32,
        mac_address: [u8; ETH_ALEN],
    ) -> Nl80211StationGetRequest {
        Nl80211StationGetRequest::new(self.0.clone(), if_index, mac_address)
    }
    /// Send an arbitrary station command and attribute list.
    pub fn request(
        &self,
        command: Nl80211Command,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211StationRequest {
        Nl80211StationRequest::new(self.0.clone(), command, attributes)
    }

    /// Subscribe this netlink socket to unexpected-frame events for an
    /// AP/GO/NAN_DATA netdev. Closing the socket is the only unsubscribe.
    pub fn subscribe_unexpected_frames(
        &self,
        if_index: u32,
    ) -> Nl80211UnexpectedFrameRequest {
        Nl80211UnexpectedFrameRequest::new(self.0.clone(), if_index)
    }
}
