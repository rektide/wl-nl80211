// SPDX-License-Identifier: MIT

use genetlink::message::RawGenlMessage;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};

use crate::event_status::{Ieee80211ReasonCode, Ieee80211StatusCode};
use crate::{
    Ieee80211AssocRespFrame, Ieee80211AuthFrame, Nl80211Attr, Nl80211Command,
    Nl80211CqmRssiEvent, Nl80211Message, Nl80211NanEvent,
    Nl80211WowlanTriggersSupport, Nl80211WowlanWakeup,
};

/// A management frame received through `NL80211_CMD_FRAME`.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211FrameReceivedEvent {
    pub if_index: Option<u32>,
    pub wdev: Option<u64>,
    pub frequency_mhz: Option<u32>,
    /// Positive KHz remainder accompanying `frequency_mhz`.
    pub frequency_offset_khz: Option<u32>,
    pub signal_dbm: Option<i32>,
    pub rx_mgmt_flags: Option<u32>,
    /// ACK transmit time, in nanoseconds of the device clock. May reset on
    /// device stop or firmware restart; `None` means not supplied.
    pub tx_hw_timestamp: Option<u64>,
    /// Frame receive time, in nanoseconds of the device clock. May reset on
    /// device stop or firmware restart; `None` means not supplied.
    pub rx_hw_timestamp: Option<u64>,
    pub frame: Vec<u8>,
    /// Complete original attribute list, including the attributes represented
    /// by the fields above, for forward compatibility.
    pub attributes: Vec<Nl80211Attr>,
}

/// Transmission status for a management frame sent with `NL80211_CMD_FRAME`.
///
/// The pinned kernel emits this on MLME multicast and suppresses zero-cookie
/// status (Linux df290809, nl80211.c:22036-22115). Subscribe before
/// transmitting if status is required; the transmit reply's cookie supplies
/// correlation. A plain `new_connection()` does not join MLME. This is distinct
/// from registered RX's socket-unicast and NAN/PMSR owner-unicast delivery.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211FrameTxStatusEvent {
    pub if_index: Option<u32>,
    pub wdev: Option<u64>,
    pub cookie: Option<u64>,
    pub acknowledged: bool,
    /// Frame transmit time, in nanoseconds of the device clock. May reset on
    /// device stop or firmware restart; `None` means not supplied.
    pub tx_hw_timestamp: Option<u64>,
    /// ACK receive time, in nanoseconds of the device clock. May reset on
    /// device stop or firmware restart; `None` means not supplied.
    pub rx_hw_timestamp: Option<u64>,
    pub frame: Vec<u8>,
    /// Complete original attribute list, including the attributes represented
    /// by the fields above, for forward compatibility.
    pub attributes: Vec<Nl80211Attr>,
}

/// Unknown transmitter reported to a socket subscribed with
/// `NL80211_CMD_UNEXPECTED_FRAME`.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211UnexpectedFrameEvent {
    pub if_index: u32,
    pub transmitter: [u8; 6],
    pub message: Nl80211Message,
}

/// An unsolicited nl80211 event received from the kernel. Events can arrive
/// through a multicast group, owner-unicast delivery, or a per-socket frame
/// registration.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211Event {
    /// `NL80211_CMD_AUTHENTICATE` event: the authentication result. `status`
    /// is [`Ieee80211StatusCode`]; `frame` is the full 802.11 authentication
    /// frame when the kernel delivered one (SAE exchanges).
    Authenticated {
        status: Ieee80211StatusCode,
        frame: Option<Vec<u8>>,
    },
    /// `NL80211_CMD_ASSOCIATE` event: the association result. `ies` are the
    /// information elements from the Association Response frame (they carry
    /// e.g. the AP's OWE DH Parameter Element for OWE networks).
    Associated {
        status: Ieee80211StatusCode,
        ies: Option<Vec<u8>>,
    },
    /// `NL80211_CMD_CONNECT` event: the connection result.
    ConnectResult {
        status: Ieee80211StatusCode,
    },
    /// `NL80211_CMD_DISCONNECT` event: the IEEE 802.11 reason code.
    Disconnect {
        reason: Ieee80211ReasonCode,
    },
    /// `NL80211_CMD_DEAUTHENTICATE` event: the AP deauthenticated the STA;
    /// `reason` is the IEEE 802.11 reason code (e.g. 2
    /// `PrevAuthNotValid` / 23 `Ieee8021xFailed` indicate a fatal
    /// credential problem, anything else is transient).
    Deauthenticated {
        reason: Ieee80211ReasonCode,
    },
    /// `NL80211_CMD_DISASSOCIATE` event: the AP disassociated the STA;
    /// `reason` is the IEEE 802.11 reason code.
    Disassociated {
        reason: Ieee80211ReasonCode,
    },
    /// `NL80211_CMD_FRAME` received-frame event preserving RX metadata.
    FrameReceived(Nl80211FrameReceivedEvent),
    /// `NL80211_CMD_FRAME_TX_STATUS` event preserving correlation and status
    /// metadata.
    FrameTxStatus(Nl80211FrameTxStatusEvent),
    /// `NL80211_CMD_CONTROL_PORT_FRAME` event: an EAPOL (802.1X control
    /// port) frame received over nl80211.
    ControlPortFrame {
        frame: Vec<u8>,
    },
    /// `NL80211_CMD_PORT_AUTHORIZED` event: the driver authorized the
    /// control port for the peer.
    PortAuthorized,
    /// `NL80211_CMD_TRIGGER_SCAN` event: a scan started.
    ScanStart,
    /// `NL80211_CMD_NEW_SCAN_RESULTS` event: a scan finished and new BSS
    /// results are available (retrieve them via a scan dump).
    NewScanResults,
    /// `NL80211_CMD_EXTERNAL_AUTH` event: the kernel asks userspace to
    /// perform the authentication (e.g. SAE) externally.
    ExternalAuth,
    /// `NL80211_CMD_SET_WOWLAN` event: the device woke up while the host
    /// was suspended; `reasons` carries the `NL80211_ATTR_WOWLAN_TRIGGERS`
    /// sub-attributes reported by `cfg80211_report_wowlan_wakeup()`.
    WowlanWakeup {
        reasons: Vec<Nl80211WowlanWakeup>,
    },
    /// `NL80211_CMD_NOTIFY_CQM` event: the connection quality monitor
    /// reported an RSSI threshold crossing of the connected AP. `wiphy` /
    /// `if_index` identify the reporting interface, `mac` the peer (when
    /// the kernel included it) and `events` the `NL80211_ATTR_CQM`
    /// sub-attributes (threshold crossing direction, RSSI level, ...).
    CqmRssi(Nl80211CqmRssiEvent),
    UnexpectedFrame(Nl80211UnexpectedFrameEvent),
    /// NAN owner-unicast or multicast event with the complete source message.
    Nan(Nl80211NanEvent),
    /// Any other command, preserving the complete unmodeled message.
    Unmodeled(Nl80211Message),
}

impl Nl80211Event {
    /// Parse a raw unsolicited netlink message into a typed event.
    ///
    /// The `NetlinkMessage<RawGenlMessage>` values come from the
    /// `UnboundedReceiver` returned by [`crate::new_connection`] or
    /// [`crate::new_multicast_connection`].
    /// Returns `None` when the message is a netlink error or cannot be
    /// parsed as an nl80211 message.
    pub fn parse(msg: NetlinkMessage<RawGenlMessage>) -> Option<Nl80211Event> {
        let (_header, payload) = msg.into_parts();
        match payload {
            NetlinkPayload::InnerMessage(raw_genlmsg) => {
                match raw_genlmsg.parse_into_genlmsg::<Nl80211Message>() {
                    Ok(genl_msg) => {
                        let nl_msg = genl_msg.payload;
                        match nl_msg.cmd {
                            Nl80211Command::ExternalAuth => {
                                Some(Nl80211Event::ExternalAuth)
                            }
                            Nl80211Command::Connect => {
                                Some(Nl80211Event::ConnectResult {
                                    status: attr_status(&nl_msg).into(),
                                })
                            }
                            Nl80211Command::Disconnect => {
                                Some(Nl80211Event::Disconnect {
                                    reason: attr_reason(&nl_msg).into(),
                                })
                            }
                            Nl80211Command::Deauthenticate => {
                                attr_frame_reason(&nl_msg)
                                    .map(|reason| {
                                        Nl80211Event::Deauthenticated { reason }
                                    })
                                    .or(Some(Nl80211Event::Unmodeled(nl_msg)))
                            }
                            Nl80211Command::Disassociate => {
                                attr_frame_reason(&nl_msg)
                                    .map(|reason| Nl80211Event::Disassociated {
                                        reason,
                                    })
                                    .or(Some(Nl80211Event::Unmodeled(nl_msg)))
                            }
                            Nl80211Command::Frame => {
                                Some(match parse_frame_received(&nl_msg) {
                                    Some(event) => {
                                        Nl80211Event::FrameReceived(event)
                                    }
                                    None => Nl80211Event::Unmodeled(nl_msg),
                                })
                            }
                            Nl80211Command::FrameTxStatus => {
                                Some(match parse_frame_tx_status(&nl_msg) {
                                    Some(event) => {
                                        Nl80211Event::FrameTxStatus(event)
                                    }
                                    None => Nl80211Event::Unmodeled(nl_msg),
                                })
                            }
                            Nl80211Command::PortAuthorized => {
                                Some(Nl80211Event::PortAuthorized)
                            }
                            Nl80211Command::TriggerScan => {
                                Some(Nl80211Event::ScanStart)
                            }
                            Nl80211Command::NewScanResults => {
                                Some(Nl80211Event::NewScanResults)
                            }
                            Nl80211Command::Authenticate => {
                                Some(parse_authenticate(&nl_msg))
                            }
                            Nl80211Command::Associate => {
                                Some(parse_associate(&nl_msg))
                            }
                            Nl80211Command::ControlPortFrame => {
                                attr_frame(&nl_msg).map(|frame| {
                                    Nl80211Event::ControlPortFrame { frame }
                                })
                            }
                            Nl80211Command::NotifyCqm => {
                                Some(parse_cqm(&nl_msg))
                            }
                            Nl80211Command::UnexpectedFrame => {
                                Some(parse_unexpected_frame(nl_msg))
                            }
                            Nl80211Command::NanNextDwNotification
                            | Nl80211Command::NanClusterJoined
                            | Nl80211Command::NanSchedUpdateDone
                            | Nl80211Command::NanUlwUpdate
                            | Nl80211Command::NanChannelEvac
                            | Nl80211Command::NanMatch
                            | Nl80211Command::DelNanFunction => Some(
                                match Nl80211NanEvent::from_message(nl_msg) {
                                    Ok(event) => Nl80211Event::Nan(event),
                                    Err(message) => {
                                        Nl80211Event::Unmodeled(message)
                                    }
                                },
                            ),
                            // The kernel also uses SET_WOWLAN as a wakeup
                            // notification; without the wakeup attribute
                            // (e.g. echoing our own trigger config) it
                            // stays an unmodelled event.
                            Nl80211Command::SetWowlan => {
                                attr_wowlan_wakeup(&nl_msg)
                                    .map(|reasons| Nl80211Event::WowlanWakeup {
                                        reasons,
                                    })
                                    .or(Some(Nl80211Event::Unmodeled(nl_msg)))
                            }
                            _ => Some(Nl80211Event::Unmodeled(nl_msg)),
                        }
                    }
                    Err(e) => {
                        log::warn!("Failed to parse nl80211 event: {e}");
                        None
                    }
                }
            }
            NetlinkPayload::Error(err) => {
                log::warn!("Netlink error event: {err:?}");
                None
            }
            _ => None,
        }
    }
}

fn parse_unexpected_frame(message: Nl80211Message) -> Nl80211Event {
    let if_index = message.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::IfIndex(value) => Some(*value),
        _ => None,
    });
    let transmitter = message.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Mac(value) => Some(*value),
        _ => None,
    });
    match (if_index, transmitter) {
        (Some(if_index), Some(transmitter)) => {
            Nl80211Event::UnexpectedFrame(Nl80211UnexpectedFrameEvent {
                if_index,
                transmitter,
                message,
            })
        }
        _ => Nl80211Event::Unmodeled(message),
    }
}

fn attr_status(msg: &Nl80211Message) -> u16 {
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::StatusCode(code) => Some(*code),
            _ => None,
        })
        .unwrap_or(0)
}

fn attr_reason(msg: &Nl80211Message) -> u16 {
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::ReasonCode(code) => Some(*code),
            _ => None,
        })
        .unwrap_or(0)
}

/// The IEEE 802.11 reason code of a deauth/disassoc event. The kernel
/// reports these events with the full management frame in
/// `NL80211_ATTR_FRAME` and no `NL80211_ATTR_REASON_CODE`; the reason
/// code sits at offset 24-25 of the frame (after the 24-byte 802.11
/// header).
fn attr_frame_reason(msg: &Nl80211Message) -> Option<Ieee80211ReasonCode> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Frame(frame) if frame.len() >= 26 => {
            Some(Ieee80211ReasonCode::from(u16::from_le_bytes([
                frame[24], frame[25],
            ])))
        }
        _ => None,
    })
}

fn attr_frame(msg: &Nl80211Message) -> Option<Vec<u8>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Frame(frame) => Some(frame.clone()),
        _ => None,
    })
}

fn parse_frame_received(
    msg: &Nl80211Message,
) -> Option<Nl80211FrameReceivedEvent> {
    let frame = attr_frame(msg)?;
    let mut event = Nl80211FrameReceivedEvent {
        if_index: None,
        wdev: None,
        frequency_mhz: None,
        frequency_offset_khz: None,
        signal_dbm: None,
        rx_mgmt_flags: None,
        tx_hw_timestamp: None,
        rx_hw_timestamp: None,
        frame,
        attributes: msg.attributes.clone(),
    };

    for attr in &msg.attributes {
        match attr {
            Nl80211Attr::IfIndex(if_index) => {
                event.if_index = Some(*if_index);
            }
            Nl80211Attr::Wdev(wdev) => {
                event.wdev = Some(*wdev);
            }
            Nl80211Attr::WiphyFreq(frequency) => {
                event.frequency_mhz = Some(*frequency);
            }
            Nl80211Attr::WiphyFreqOffset(offset) => {
                event.frequency_offset_khz = Some(*offset);
            }
            Nl80211Attr::RxSignalDbm(signal) => {
                event.signal_dbm = Some(*signal)
            }
            Nl80211Attr::RxMgmtFlags(flags) => {
                event.rx_mgmt_flags = Some(*flags)
            }
            Nl80211Attr::TxHwTimestamp(timestamp) => {
                event.tx_hw_timestamp = Some(*timestamp);
            }
            Nl80211Attr::RxHwTimestamp(timestamp) => {
                event.rx_hw_timestamp = Some(*timestamp);
            }
            _ => {}
        }
    }

    Some(event)
}

fn parse_frame_tx_status(
    msg: &Nl80211Message,
) -> Option<Nl80211FrameTxStatusEvent> {
    let frame = attr_frame(msg)?;
    let mut event = Nl80211FrameTxStatusEvent {
        if_index: None,
        wdev: None,
        cookie: None,
        acknowledged: false,
        tx_hw_timestamp: None,
        rx_hw_timestamp: None,
        frame,
        attributes: msg.attributes.clone(),
    };

    for attr in &msg.attributes {
        match attr {
            Nl80211Attr::IfIndex(if_index) => event.if_index = Some(*if_index),
            Nl80211Attr::Wdev(wdev) => event.wdev = Some(*wdev),
            Nl80211Attr::Cookie(cookie) => event.cookie = Some(*cookie),
            Nl80211Attr::Ack => event.acknowledged = true,
            Nl80211Attr::TxHwTimestamp(timestamp) => {
                event.tx_hw_timestamp = Some(*timestamp);
            }
            Nl80211Attr::RxHwTimestamp(timestamp) => {
                event.rx_hw_timestamp = Some(*timestamp);
            }
            _ => {}
        }
    }

    Some(event)
}

fn attr_wowlan_wakeup(
    msg: &Nl80211Message,
) -> Option<Vec<Nl80211WowlanWakeup>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::WowlanTriggers(triggers) => Some(
            triggers
                .iter()
                .filter_map(wowlan_wakeup_from_support)
                .collect(),
        ),
        _ => None,
    })
}

/// Convert an armed trigger (as parsed from `NL80211_ATTR_WOWLAN_TRIGGERS`)
/// into the wake reason it represents. Flag triggers map directly;
/// set/capability-side payload triggers (`PktPattern`, `NetDetect`,
/// `TcpConnection`) have no wake-report equivalent and are skipped.
fn wowlan_wakeup_from_support(
    trigger: &Nl80211WowlanTriggersSupport,
) -> Option<Nl80211WowlanWakeup> {
    match trigger {
        Nl80211WowlanTriggersSupport::Any => Some(Nl80211WowlanWakeup::Any),
        Nl80211WowlanTriggersSupport::Disconnect => {
            Some(Nl80211WowlanWakeup::Disconnect)
        }
        Nl80211WowlanTriggersSupport::MagicPkt => {
            Some(Nl80211WowlanWakeup::MagicPkt)
        }
        Nl80211WowlanTriggersSupport::GtkRekeyFailure => {
            Some(Nl80211WowlanWakeup::GtkRekeyFailure)
        }
        Nl80211WowlanTriggersSupport::EapIdentRequest => {
            Some(Nl80211WowlanWakeup::EapIdentRequest)
        }
        Nl80211WowlanTriggersSupport::FourWayHandshake => {
            Some(Nl80211WowlanWakeup::FourWayHandshake)
        }
        Nl80211WowlanTriggersSupport::RfkillRelease => {
            Some(Nl80211WowlanWakeup::RfkillRelease)
        }
        Nl80211WowlanTriggersSupport::Other(nla) => {
            Some(Nl80211WowlanWakeup::Other(nla.clone()))
        }
        Nl80211WowlanTriggersSupport::PktPattern(_)
        | Nl80211WowlanTriggersSupport::GtkRekeySupported
        | Nl80211WowlanTriggersSupport::NetDetect(_)
        | Nl80211WowlanTriggersSupport::TcpConnection(_) => None,
    }
}

fn attr_ie(msg: &Nl80211Message) -> Option<Vec<u8>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Ie(ie) => Some(ie.clone()),
        _ => None,
    })
}

fn parse_cqm(msg: &Nl80211Message) -> Nl80211Event {
    let mut wiphy = 0;
    let mut if_index = 0;
    let mut mac = None;
    let mut events = Vec::new();
    for attr in &msg.attributes {
        match attr {
            Nl80211Attr::Wiphy(w) => wiphy = *w,
            Nl80211Attr::IfIndex(i) => if_index = *i,
            Nl80211Attr::Mac(m) => mac = Some(*m),
            Nl80211Attr::Cqm(cqm) => events.extend(cqm.iter().cloned()),
            _ => {}
        }
    }
    Nl80211Event::CqmRssi(Nl80211CqmRssiEvent {
        wiphy,
        if_index,
        mac,
        events,
    })
}

fn parse_authenticate(msg: &Nl80211Message) -> Nl80211Event {
    let mut status = Ieee80211StatusCode::from(attr_status(msg));
    let frame = attr_frame(msg);

    // The kernel may deliver the authentication result without a
    // NL80211_ATTR_STATUS_CODE, relying on the status code inside the
    // 802.11 authentication frame.
    if status == Ieee80211StatusCode::Success {
        if let Some(ref frame) = frame {
            if let Ok(auth_frame) = Ieee80211AuthFrame::parse(frame) {
                status = auth_frame.status_code;
            }
        }
    }

    Nl80211Event::Authenticated { status, frame }
}

fn parse_associate(msg: &Nl80211Message) -> Nl80211Event {
    // mac80211/cfg80211 deliver the (Re)Association Response as a full
    // management frame in NL80211_ATTR_FRAME, without
    // NL80211_ATTR_STATUS_CODE. Parse the standard frame layout for the
    // status code and the response IEs.
    let assoc_frame = attr_frame(msg)
        .and_then(|frame| Ieee80211AssocRespFrame::parse(&frame).ok());

    let status = assoc_frame
        .as_ref()
        .map(|frame| frame.status_code)
        .or_else(|| {
            msg.attributes.iter().find_map(|attr| match attr {
                Nl80211Attr::StatusCode(code) => Some((*code).into()),
                _ => None,
            })
        })
        .unwrap_or(Ieee80211StatusCode::Success);
    // The parsed frame body keeps AID(2) + IEs as `remains`; the event's
    // IEs start after the AID.
    let ies = attr_ie(msg).or_else(|| {
        assoc_frame
            .as_ref()
            .map(|frame| frame.remains.get(2..).unwrap_or_default().to_vec())
    });

    Nl80211Event::Associated { status, ies }
}
