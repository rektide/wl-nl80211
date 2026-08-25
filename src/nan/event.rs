// SPDX-License-Identifier: MIT

// Most documentation comments are copied and modified from linux kernel
// include/uapi/linux/nl80211.h which is holding these license disclaimer:
/*
 * 802.11 netlink interface public header
 *
 * Copyright 2006-2010 Johannes Berg <johannes@sipsolutions.net>
 * Copyright 2015-2017	Intel Deutschland GmbH
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 */

use crate::mac::ETH_ALEN;
use crate::nan::{
    Nl80211NanChannel, Nl80211NanFunction,
};
use crate::{Nl80211Attr, Nl80211Command, Nl80211Message};


/// A NAN event reported by the kernel: cluster membership, discovery
/// window timing, legacy offloaded-DE matches/terminations, schedule
/// completion and availability updates.
///
/// Except for the legacy multicast paths (`NAN_MATCH`, function
/// termination on non-socket-owned interfaces), these events are sent
/// **unicast to the socket owning the NAN interface** (see
/// `NL80211_ATTR_SOCKET_OWNER`), so the owning connection's unsolicited
/// receiver must be drained continuously even while a separate connection
/// issues commands.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanEvent {
    /// `NL80211_CMD_NAN_CLUSTER_JOINED`: the interface joined an existing
    /// NAN cluster or created a new one; `cluster_id` is carried in
    /// `NL80211_ATTR_MAC`.
    ClusterJoined {
        wiphy: u32,
        wdev: u64,
        cluster_id: [u8; ETH_ALEN],
        /// `NL80211_ATTR_NAN_NEW_CLUSTER`: a new cluster was created
        /// instead of joining an existing one.
        new_cluster: bool,
    },
    /// `NL80211_CMD_NAN_NEXT_DW_NOTIFICATION`: owner-unicast notification
    /// of the next discovery window. SDF transmission for that window is
    /// requested separately with `NL80211_CMD_FRAME`; the device takes
    /// care of actual transmission timing.
    NextDiscoveryWindow {
        wiphy: u32,
        wdev: u64,
        /// `NL80211_ATTR_WIPHY_FREQ`: frequency in MHz of the next
        /// discovery window.
        freq_mhz: u32,
    },
    /// `NL80211_CMD_NAN_MATCH` (legacy offloaded Discovery Engine only):
    /// a published function matched a subscription. The local function
    /// carries (at least) its instance ID, the peer function its type,
    /// instance ID and optional service information.
    Match {
        wiphy: u32,
        if_index: Option<u32>,
        wdev: Option<u64>,
        cookie: Option<u64>,
        /// `NL80211_ATTR_MAC`: the peer's address.
        peer_mac: Option<[u8; ETH_ALEN]>,
        local_func: Nl80211NanFunction,
        peer_func: Nl80211NanFunction,
    },
    /// `NL80211_CMD_DEL_NAN_FUNCTION` notification (legacy offloaded
    /// Discovery Engine only): a function was terminated. `func`
    /// carries the instance ID and termination reason; `cookie` the
    /// function cookie from `ADD_NAN_FUNCTION`.
    FunctionTerminated {
        wiphy: u32,
        if_index: Option<u32>,
        wdev: Option<u64>,
        cookie: Option<u64>,
        func: Nl80211NanFunction,
    },
    /// `NL80211_CMD_NAN_SCHED_UPDATE_DONE`: a deferred local schedule
    /// update finished; [`success`] reports whether it was applied.
    ScheduleUpdateDone {
        wiphy: u32,
        wdev: u64,
        success: bool,
    },
    /// `NL80211_CMD_NAN_ULW_UPDATE`: owner-unicast notification with the
    /// device's updated ULW blob, to attach to frames sent to peers.
    UlwUpdate {
        wiphy: u32,
        wdev: u64,
        ulw: Vec<u8>,
    },
    /// `NL80211_CMD_NAN_CHANNEL_EVAC`: a NAN channel had to be evacuated;
    /// reconfigure the local schedule accordingly. Only the channel
    /// definition part of [`channel`] is populated.
    ChannelEvacuation {
        wiphy: u32,
        wdev: u64,
        channel: Nl80211NanChannel,
    },
}

impl Nl80211NanEvent {
    pub(crate) fn parse(msg: &Nl80211Message) -> Option<Self> {
        let mut wiphy = 0u32;
        let mut if_index = None;
        let mut wdev = None;
        let mut mac = None;
        let mut cookie = None;
        let mut freq_mhz = None;
        for attr in &msg.attributes {
            match attr {
                Nl80211Attr::Wiphy(v) => wiphy = *v,
                Nl80211Attr::IfIndex(v) => if_index = Some(*v),
                Nl80211Attr::Wdev(v) => wdev = Some(*v),
                Nl80211Attr::Mac(v) => mac = Some(*v),
                Nl80211Attr::Cookie(v) => cookie = Some(*v),
                Nl80211Attr::WiphyFreq(v) => freq_mhz = Some(*v),
                _ => {}
            }
        }
        match msg.cmd {
            Nl80211Command::NanClusterJoined => {
                let cluster_id = mac?;
                Some(Self::ClusterJoined {
                    wiphy,
                    wdev: wdev?,
                    cluster_id,
                    new_cluster: msg.attributes.iter().any(|attr| {
                        matches!(attr, Nl80211Attr::NanNewCluster)
                    }),
                })
            }
            Nl80211Command::NanNextDwNotification => {
                Some(Self::NextDiscoveryWindow {
                    wiphy,
                    wdev: wdev?,
                    freq_mhz: freq_mhz?,
                })
            }
            Nl80211Command::NanMatch => {
                let nan_match = msg.attributes.iter().find_map(|attr| {
                    match attr {
                        Nl80211Attr::NanMatch(m) => Some(m),
                        _ => None,
                    }
                })?;
                Some(Self::Match {
                    wiphy,
                    if_index,
                    wdev,
                    cookie,
                    peer_mac: mac,
                    local_func: nan_match.local.clone(),
                    peer_func: nan_match.peer.clone(),
                })
            }
            Nl80211Command::DelNanFunction => {
                // As a request this carries only WDEV + COOKIE; as a
                // termination notification it also carries the nested
                // NAN_FUNC with instance ID and reason.
                let func =
                    msg.attributes.iter().find_map(|attr| match attr {
                        Nl80211Attr::NanFunc(func) => Some(func.clone()),
                        _ => None,
                    })?;
                if func.instance_id.is_none() && func.term_reason.is_none() {
                    return None;
                }
                Some(Self::FunctionTerminated {
                    wiphy,
                    if_index,
                    wdev,
                    cookie,
                    func,
                })
            }
            Nl80211Command::NanSchedUpdateDone => {
                let success = msg.attributes.iter().any(|attr| {
                    matches!(attr, Nl80211Attr::NanSchedUpdateSuccess)
                });
                Some(Self::ScheduleUpdateDone {
                    wiphy,
                    wdev: wdev?,
                    success,
                })
            }
            Nl80211Command::NanUlwUpdate => {
                let ulw = msg.attributes.iter().find_map(|attr| match attr {
                    Nl80211Attr::NanUlw(ulw) => Some(ulw.clone()),
                    _ => None,
                })
                // The kernel may report an ULW update without a blob when
                // the device stopped publishing ULWs.
                .unwrap_or_default();
                Some(Self::UlwUpdate {
                    wiphy,
                    wdev: wdev?,
                    ulw,
                })
            }
            Nl80211Command::NanChannelEvac => {
                let channel =
                    msg.attributes.iter().find_map(|attr| match attr {
                        Nl80211Attr::NanChannel(channel) => {
                            Some(channel.clone())
                        }
                        _ => None,
                    })?;
                Some(Self::ChannelEvacuation {
                    wiphy,
                    wdev: wdev?,
                    channel,
                })
            }
            _ => None,
        }
    }
}

/// A received IEEE 802.11 management frame (`NL80211_CMD_FRAME` event)
/// with the metadata the kernel reports alongside it.
///
/// Frames are delivered to sockets that registered for the frame type via
/// `NL80211_CMD_REGISTER_FRAME`, unicast to the registering (or owning)
/// socket. Peer source/destination addresses live in the 802.11 frame
/// header itself, not in separate attributes. Unmodelled metadata
/// attributes are preserved in [`other`](Self::other).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211FrameEvent {
    /// `NL80211_ATTR_WIPHY`.
    pub wiphy: u32,
    /// `NL80211_ATTR_IFINDEX`, present when the interface is a netdev
    /// (a NAN management interface only has a `wdev`).
    pub if_index: Option<u32>,
    /// `NL80211_ATTR_WDEV`.
    pub wdev: Option<u64>,
    /// `NL80211_ATTR_WIPHY_FREQ`: receive frequency in MHz.
    pub freq_mhz: Option<u32>,
    /// `NL80211_ATTR_WIPHY_FREQ_OFFSET`: receive frequency offset in kHz.
    pub freq_offset_khz: Option<u32>,
    /// `NL80211_ATTR_RX_SIGNAL_DBM`: signal strength in dBm (s32).
    pub signal_dbm: Option<i32>,
    /// The raw IEEE 802.11 frame (`NL80211_ATTR_FRAME`).
    pub frame: Vec<u8>,
    /// Unmodelled metadata attributes (RX flags, hardware timestamps,
    /// MLO link ID, ...), preserved so nothing is silently dropped.
    pub other: Vec<Nl80211Attr>,
}

/// Transmission status of a management frame sent with
/// `NL80211_CMD_FRAME` (`NL80211_CMD_FRAME_TX_STATUS` event); correlate
/// with the request reply through [`cookie`](Self::cookie).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211FrameTxStatus {
    /// `NL80211_ATTR_WIPHY`.
    pub wiphy: u32,
    /// `NL80211_ATTR_IFINDEX`, present for netdev interfaces.
    pub if_index: Option<u32>,
    /// `NL80211_ATTR_WDEV`.
    pub wdev: Option<u64>,
    /// `NL80211_ATTR_COOKIE`: the cookie returned by the frame TX reply.
    pub cookie: u64,
    /// `NL80211_ATTR_ACK`: whether the peer acknowledged the frame.
    pub acked: bool,
    /// `NL80211_ATTR_FRAME`: the transmitted frame.
    pub frame: Vec<u8>,
}
