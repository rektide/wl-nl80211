// SPDX-License-Identifier: MIT

use std::num::NonZeroU8;

use futures::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    nan::{
        Nl80211NanConfig, Nl80211NanFunction, Nl80211NanLocalSchedule,
        Nl80211NanPeerSchedule,
    },
    nl80211_execute,
    Nl80211Attr, Nl80211BandTypes, Nl80211Command, Nl80211Error,
    Nl80211Handle, Nl80211Message,
};

/// Handle for issuing NAN requests, obtained from
/// [`Nl80211Handle::nan()`](crate::Nl80211Handle::nan).
#[derive(Debug, Clone)]
pub struct Nl80211NanHandle(Nl80211Handle);

impl Nl80211NanHandle {
    pub fn new(handle: Nl80211Handle) -> Self {
        Self(handle)
    }

    /// Start NAN operation on the given NAN management interface
    /// (kernel command `NL80211_CMD_START_NAN`). NAN must not be running
    /// yet on this interface (`-EEXIST` otherwise).
    pub fn start(&mut self, start: Nl80211NanStart) -> Nl80211NanRequest {
        Nl80211NanRequest::new(
            self.0.clone(),
            Nl80211Command::StartNan,
            start.build(),
        )
    }

    /// Stop NAN operation (kernel command `NL80211_CMD_STOP_NAN`).
    pub fn stop(&mut self, wdev: u64) -> Nl80211NanRequest {
        Nl80211NanRequest::new(
            self.0.clone(),
            Nl80211Command::StopNan,
            vec![Nl80211Attr::Wdev(wdev)],
        )
    }

    /// Change the configuration of a running NAN cluster (kernel command
    /// `NL80211_CMD_CHANGE_NAN_CONFIG`). At least one field must change;
    /// previously configured [`Nl80211NanConfig`] nested attributes must
    /// be provided again even when unchanged.
    pub fn change_config(
        &mut self,
        change: Nl80211NanChangeConfig,
    ) -> Result<Nl80211NanRequest, Nl80211Error> {
        let attributes = change.build().ok_or_else(|| {
            Nl80211Error::InvalidArgument(
                "NL80211_CMD_CHANGE_NAN_CONFIG requires a changed \
                 master preference, band restriction or configuration"
                    .to_string(),
            )
        })?;
        Ok(Nl80211NanRequest::new(
            self.0.clone(),
            Nl80211Command::ChangeNanConfig,
            attributes,
        ))
    }

    /// Set the local NAN schedule (kernel command
    /// `NL80211_CMD_NAN_SET_LOCAL_SCHED`). NAN must be operational.
    ///
    /// Clearing the schedule means passing an all-unavailable
    /// [`time_slots`](Nl80211NanLocalSchedule::time_slots) map without
    /// channels and without an availability blob.
    pub fn set_local_schedule(
        &mut self,
        wdev: u64,
        schedule: &Nl80211NanLocalSchedule,
    ) -> Result<Nl80211NanRequest, Nl80211Error> {
        schedule.validate().map_err(|e| Nl80211Error::InvalidArgument(e.to_string()))?;
        Ok(Nl80211NanRequest::new(
            self.0.clone(),
            Nl80211Command::NanSetLocalSched,
            local_schedule_attrs(wdev, schedule),
        ))
    }

    /// Set one peer's NAN schedule (kernel command
    /// `NL80211_CMD_NAN_SET_PEER_SCHED`). NAN must be operational and an
    /// NMI station must exist for the peer first.
    pub fn set_peer_schedule(
        &mut self,
        wdev: u64,
        schedule: &Nl80211NanPeerSchedule,
    ) -> Result<Nl80211NanRequest, Nl80211Error> {
        schedule.validate().map_err(|e| Nl80211Error::InvalidArgument(e.to_string()))?;
        Ok(Nl80211NanRequest::new(
            self.0.clone(),
            Nl80211Command::NanSetPeerSched,
            peer_schedule_attrs(wdev, schedule),
        ))
    }

    /// Add a legacy offloaded Discovery Engine function (kernel command
    /// `NL80211_CMD_ADD_NAN_FUNCTION`).
    ///
    /// Devices reporting the userspace Discovery Engine capability
    /// ([`userspace_de`](crate::Nl80211NanCapabilities::userspace_de))
    /// reject this command with `-EOPNOTSUPP`; transport management frames
    /// directly there instead.
    ///
    /// On success the kernel replies with the assigned
    /// [`cookie`](Nl80211Attr::Cookie) and the function's
    /// [`instance_id`](Nl80211NanFunction::instance_id). Function events
    /// may arrive before this reply; the cookie is pre-assigned by the
    /// kernel exactly so those events can be correlated.
    pub fn add_function(
        &mut self,
        wdev: u64,
        function: Nl80211NanFunction,
    ) -> Nl80211NanRequest {
        Nl80211NanRequest::new(
            self.0.clone(),
            Nl80211Command::AddNanFunction,
            vec![
                Nl80211Attr::Wdev(wdev),
                Nl80211Attr::NanFunc(function),
            ],
        )
    }

    /// Delete a legacy offloaded Discovery Engine function by its cookie
    /// (kernel command `NL80211_CMD_DEL_NAN_FUNCTION`).
    pub fn del_function(&mut self, wdev: u64, cookie: u64)
        -> Nl80211NanRequest {
        Nl80211NanRequest::new(
            self.0.clone(),
            Nl80211Command::DelNanFunction,
            vec![Nl80211Attr::Wdev(wdev), Nl80211Attr::Cookie(cookie)],
        )
    }
}

/// Sends a NAN lifecycle/schedule/function request (`START_NAN`,
/// `STOP_NAN`, `CHANGE_NAN_CONFIG`, `NAN_SET_LOCAL_SCHED`,
/// `NAN_SET_PEER_SCHED`, `ADD_NAN_FUNCTION`, `DEL_NAN_FUNCTION`).
///
/// A successful completion of the returned stream only means the kernel
/// accepted the request; unsupported drivers reply with a netlink error
/// (e.g. `-EOPNOTSUPP`).
#[derive(Debug)]
pub struct Nl80211NanRequest {
    handle: Nl80211Handle,
    cmd: Nl80211Command,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211NanRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        cmd: Nl80211Command,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self {
            handle,
            cmd,
            attributes,
        }
    }

    /// Send the request.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self {
            mut handle,
            cmd,
            attributes,
        } = self;
        let nl80211_msg = Nl80211Message {
            cmd,
            attributes,
        };
        nl80211_execute(&mut handle, nl80211_msg, NLM_F_REQUEST | NLM_F_ACK)
            .await
    }
}

/// Request to start a NAN cluster (`NL80211_CMD_START_NAN`).
#[derive(Debug)]
pub struct Nl80211NanStart {
    wdev: u64,
    master_pref: NonZeroU8,
    bands: Option<Nl80211BandTypes>,
    config: Option<Nl80211NanConfig>,
}

impl Nl80211NanStart {
    /// Start building a start request for the NAN management interface
    /// `wdev`.
    ///
    /// `master_pref` is the mandatory master preference (1-255; higher
    /// values win cluster anchor elections).
    pub fn new(wdev: u64, master_pref: NonZeroU8) -> Self {
        Self {
            wdev,
            master_pref,
            bands: None,
            config: None,
        }
    }

    /// Restrict discovery/beaconing to these bands
    /// (`NL80211_ATTR_BANDS`).
    pub fn bands(mut self, bands: Nl80211BandTypes) -> Self {
        self.bands = Some(bands);
        self
    }

    /// Extended cluster configuration (`NL80211_ATTR_NAN_CONFIG`).
    pub fn config(mut self, config: Nl80211NanConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Build the attribute list of a `NL80211_CMD_START_NAN` request.
    pub fn build(self) -> Vec<Nl80211Attr> {
        let mut ret = vec![
            Nl80211Attr::Wdev(self.wdev),
            Nl80211Attr::NanMasterPref(self.master_pref.get()),
        ];
        if let Some(bands) = self.bands {
            ret.push(Nl80211Attr::Bands(bands));
        }
        if let Some(config) = self.config {
            ret.push(Nl80211Attr::NanConfig(config));
        }
        ret
    }
}

/// Request to change the configuration of a running NAN cluster
/// (`NL80211_CMD_CHANGE_NAN_CONFIG`).
#[derive(Debug)]
pub struct Nl80211NanChangeConfig {
    wdev: u64,
    master_pref: Option<NonZeroU8>,
    bands: Option<Nl80211BandTypes>,
    config: Option<Nl80211NanConfig>,
}

impl Nl80211NanChangeConfig {
    /// Target the NAN management interface `wdev`. At least one of
    /// [`master_pref`](Self::master_pref), [`bands`](Self::bands) or
    /// [`config`](Self::config) must be set, otherwise the kernel rejects
    /// the request.
    pub fn new(wdev: u64) -> Self {
        Self {
            wdev,
            master_pref: None,
            bands: None,
            config: None,
        }
    }

    /// New master preference (`NL80211_ATTR_NAN_MASTER_PREF`, nonzero).
    pub fn master_pref(mut self, pref: NonZeroU8) -> Self {
        self.master_pref = Some(pref);
        self
    }

    /// New band restriction (`NL80211_ATTR_BANDS`).
    pub fn bands(mut self, bands: Nl80211BandTypes) -> Self {
        self.bands = Some(bands);
        self
    }

    /// New extended configuration (`NL80211_ATTR_NAN_CONFIG`). All
    /// previously configured nested attributes must be included again,
    /// unchanged ones included.
    pub fn config(mut self, config: Nl80211NanConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Build the attribute list of a `NL80211_CMD_CHANGE_NAN_CONFIG`
    /// request, or `None` when nothing would change.
    pub fn build(self) -> Option<Vec<Nl80211Attr>> {
        if self.master_pref.is_none()
            && self.bands.is_none()
            && self.config.is_none()
        {
            return None;
        }
        let mut ret = vec![Nl80211Attr::Wdev(self.wdev)];
        if let Some(pref) = self.master_pref {
            ret.push(Nl80211Attr::NanMasterPref(pref.get()));
        }
        if let Some(bands) = self.bands {
            ret.push(Nl80211Attr::Bands(bands));
        }
        if let Some(config) = self.config {
            ret.push(Nl80211Attr::NanConfig(config));
        }
        Some(ret)
    }
}

fn local_schedule_attrs(
    wdev: u64,
    schedule: &Nl80211NanLocalSchedule,
) -> Vec<Nl80211Attr> {
    let mut ret = vec![
        Nl80211Attr::Wdev(wdev),
        Nl80211Attr::NanTimeSlots(schedule.time_slots.clone()),
    ];
    for channel in &schedule.channels {
        ret.push(Nl80211Attr::NanChannel(channel.clone()));
    }
    if let Some(blob) = &schedule.avail_blob {
        ret.push(Nl80211Attr::NanAvailBlob(blob.clone()));
    }
    if schedule.deferred {
        ret.push(Nl80211Attr::NanSchedDeferred);
    }
    ret
}

fn peer_schedule_attrs(
    wdev: u64,
    schedule: &Nl80211NanPeerSchedule,
) -> Vec<Nl80211Attr> {
    let mut ret = Vec::new();
    if let Some(mac) = schedule.peer_mac {
        ret.push(Nl80211Attr::Wdev(wdev));
        ret.push(Nl80211Attr::Mac(mac));
    } else {
        // validate() already rejected schedules without a peer MAC.
        ret.push(Nl80211Attr::Wdev(wdev));
    }
    if let Some(dw) = schedule.committed_dw {
        ret.push(Nl80211Attr::NanCommittedDw(dw));
    }
    if let Some(seq_id) = schedule.seq_id {
        ret.push(Nl80211Attr::NanSeqId(seq_id));
    }
    for channel in &schedule.channels {
        ret.push(Nl80211Attr::NanChannel(channel.clone()));
    }
    if !schedule.peer_maps.is_empty() {
        ret.push(Nl80211Attr::NanPeerMaps(schedule.peer_maps.clone()));
    }
    if let Some(ulw) = &schedule.ulw {
        ret.push(Nl80211Attr::NanUlw(ulw.clone()));
    }
    if let Some(t) = schedule.max_chan_switch_time {
        ret.push(Nl80211Attr::NanMaxChanSwitchTime(t));
    }
    ret.extend(schedule.other.iter().cloned().map(|nla| {
        Nl80211Attr::Other(nla)
    }));
    ret
}
