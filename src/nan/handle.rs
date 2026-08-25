// SPDX-License-Identifier: MIT

use crate::{Nl80211Attr, Nl80211Command, Nl80211Handle};

use super::{
    Nl80211NanAddFunction, Nl80211NanChangeConfig, Nl80211NanLocalSchedule,
    Nl80211NanPeerSchedule, Nl80211NanRequest, Nl80211NanStart,
};

#[derive(Clone, Debug)]
pub struct Nl80211NanHandle {
    handle: Nl80211Handle,
}

impl Nl80211NanHandle {
    pub(crate) fn new(handle: Nl80211Handle) -> Self {
        Self { handle }
    }

    pub fn start(&self, request: Nl80211NanStart) -> Nl80211NanRequest {
        self.raw(Nl80211Command::StartNan, request.attributes())
    }
    pub fn stop(&self, wdev: u64) -> Nl80211NanRequest {
        self.raw(Nl80211Command::StopNan, vec![Nl80211Attr::Wdev(wdev)])
    }
    pub fn change_config(
        &self,
        request: Nl80211NanChangeConfig,
    ) -> Nl80211NanRequest {
        self.raw(Nl80211Command::ChangeNanConfig, request.attributes())
    }
    pub fn add_function(
        &self,
        request: Nl80211NanAddFunction,
    ) -> Nl80211NanRequest {
        self.raw(Nl80211Command::AddNanFunction, request.attributes())
    }
    pub fn delete_function(&self, wdev: u64, cookie: u64) -> Nl80211NanRequest {
        self.raw(
            Nl80211Command::DelNanFunction,
            vec![Nl80211Attr::Wdev(wdev), Nl80211Attr::Cookie(cookie)],
        )
    }
    pub fn set_local_schedule(
        &self,
        wdev: u64,
        schedule: Nl80211NanLocalSchedule,
    ) -> Nl80211NanRequest {
        let mut attrs = vec![Nl80211Attr::Wdev(wdev)];
        attrs.extend(schedule.attributes());
        self.raw(Nl80211Command::NanSetLocalSched, attrs)
    }
    pub fn set_peer_schedule(
        &self,
        wdev: u64,
        schedule: Nl80211NanPeerSchedule,
    ) -> Nl80211NanRequest {
        let mut attrs = vec![Nl80211Attr::Wdev(wdev)];
        attrs.extend(schedule.attributes());
        self.raw(Nl80211Command::NanSetPeerSched, attrs)
    }
    /// Send a NAN command with a caller-provided attribute list.
    pub fn raw(
        &self,
        command: Nl80211Command,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211NanRequest {
        Nl80211NanRequest::new(self.handle.clone(), command, attributes)
    }
}
