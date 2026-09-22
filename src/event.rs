// SPDX-License-Identifier: MIT

use genetlink::message::RawGenlMessage;
use netlink_packet_core::{
    DecodeError, ErrorMessage, NetlinkMessage, NetlinkPayload,
};

use crate::event_status::{Ieee80211ReasonCode, Ieee80211StatusCode};
use crate::{
    Ieee80211AssocRespFrame, Ieee80211AuthFrame, Ieee80211EapolFrame,
    Ieee80211Frame, Nl80211Attr, Nl80211Command, Nl80211CqmRssiEvent,
    Nl80211Message, Nl80211RekeyData, Nl80211WowlanTriggersSupport,
    Nl80211WowlanWakeup, ETH_ALEN,
};

/// A management frame received through `NL80211_CMD_FRAME`.
///
/// `frame` and `attributes` are authoritative. Parsing the IEEE frame is an
/// optional view and never removes malformed or not-yet-modelled bytes.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211FrameReceivedEvent {
    /// Netdev interface index, when the event concerns a netdev-backed
    /// interface.
    pub if_index: Option<u32>,
    /// Wireless-device identifier, including for non-netdev interfaces.
    pub wdev: Option<u64>,
    /// Primary channel frequency in MHz.
    pub frequency_mhz: Option<u32>,
    /// Positive kHz remainder accompanying `frequency_mhz`.
    pub frequency_offset_khz: Option<u32>,
    /// Received signal strength in dBm.
    pub signal_dbm: Option<i32>,
    /// Kernel RX-management flags.
    pub rx_mgmt_flags: Option<u32>,
    /// ACK transmit time in nanoseconds of the device clock.
    pub tx_hw_timestamp: Option<u64>,
    /// Frame receive time in nanoseconds of the device clock.
    pub rx_hw_timestamp: Option<u64>,
    /// Complete raw IEEE 802.11 frame bytes.
    pub frame: Vec<u8>,
    /// Complete original attribute list, including unknown attributes.
    pub attributes: Vec<Nl80211Attr>,
}

impl Nl80211FrameReceivedEvent {
    /// Parse the retained raw frame without changing the authoritative bytes.
    pub fn parsed_frame(&self) -> Result<Ieee80211Frame, DecodeError> {
        Ieee80211Frame::parse(&self.frame)
    }
}

/// Transmission status for a management frame sent with `NL80211_CMD_FRAME`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211FrameTxStatusEvent {
    /// Netdev interface index, when the event concerns a netdev-backed
    /// interface.
    pub if_index: Option<u32>,
    /// Wireless-device identifier, including for non-netdev interfaces.
    pub wdev: Option<u64>,
    /// Cookie returned by the corresponding frame transmit request.
    pub cookie: Option<u64>,
    /// Whether the peer acknowledged the transmitted frame.
    pub acknowledged: bool,
    /// Frame transmit time in nanoseconds of the device clock.
    pub tx_hw_timestamp: Option<u64>,
    /// ACK receive time in nanoseconds of the device clock.
    pub rx_hw_timestamp: Option<u64>,
    /// Complete raw IEEE 802.11 frame bytes.
    pub frame: Vec<u8>,
    /// Complete original attribute list, including unknown attributes.
    pub attributes: Vec<Nl80211Attr>,
}

/// A raw generic-netlink event whose known nl80211 attributes could not be
/// decoded.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211MalformedEvent {
    /// Original generic-netlink header, family ID, and untouched attribute
    /// bytes.
    pub message: RawGenlMessage,
    /// Human-readable decode error. The underlying `DecodeError` is not
    /// cloneable or comparable, so its complete display text is retained.
    pub error: String,
}

impl Nl80211FrameTxStatusEvent {
    /// Parse the retained raw frame without changing the authoritative bytes.
    pub fn parsed_frame(&self) -> Result<Ieee80211Frame, DecodeError> {
        Ieee80211Frame::parse(&self.frame)
    }
}

/// `NL80211_CMD_AUTHENTICATE` event.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventAuthenticated {
    /// The authentication result status.
    pub status: Ieee80211StatusCode,
    /// The full 802.11 authentication frame, parsed, when the kernel
    /// delivered one (SAE exchanges).
    pub frame: Option<Ieee80211AuthFrame>,
}

/// `NL80211_CMD_ASSOCIATE` event.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventAssociated {
    /// The association result status.
    pub status: Ieee80211StatusCode,
    /// Information elements from the Association Response frame.
    pub ies: Option<Vec<u8>>,
}

/// `NL80211_CMD_SET_REKEY_OFFLOAD` notification.
///
/// The driver/firmware completed a GTK rekey on its own (GTK rekey
/// offload during WoWLAN suspend) and reports the BSSID and the replay
/// counter it used, so the supplicant can keep its replay counter state
/// in sync with the device.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventRekeyOffload {
    /// BSSID of the AP the GTK was rekeyed with.
    pub bssid: [u8; ETH_ALEN],
    /// Replay counter used by the driver/firmware.
    pub replay_ctr: [u8; 8],
}

/// An unsolicited nl80211 event received from the kernel.
///
/// Events may arrive through a multicast group or through owner-unicast on the
/// socket that submitted an operation or frame registration. Management-frame
/// registrations are socket-owned: callers must drain the receiver associated
/// with that same socket and keep it alive for as long as delivery is needed.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211Event {
    /// `NL80211_CMD_AUTHENTICATE` event: the authentication result.
    Authenticated(Nl80211EventAuthenticated),
    /// `NL80211_CMD_ASSOCIATE` event: the association result.
    Associated(Nl80211EventAssociated),
    /// `NL80211_CMD_CONNECT` event: the connection result.
    ConnectResult(Ieee80211StatusCode),
    /// `NL80211_CMD_DISCONNECT` event.
    Disconnect(Ieee80211ReasonCode),
    /// `NL80211_CMD_DEAUTHENTICATE` event.
    Deauthenticated(Ieee80211ReasonCode),
    /// `NL80211_CMD_DISASSOCIATE` event.
    Disassociated(Ieee80211ReasonCode),
    /// `NL80211_CMD_FRAME` received-frame event preserving RX metadata.
    FrameReceived(Nl80211FrameReceivedEvent),
    /// `NL80211_CMD_FRAME_TX_STATUS` event preserving correlation metadata.
    FrameTxStatus(Nl80211FrameTxStatusEvent),
    /// `NL80211_CMD_CONTROL_PORT_FRAME` event.
    ControlPortFrame(Ieee80211EapolFrame),
    /// `NL80211_CMD_PORT_AUTHORIZED` event.
    PortAuthorized,
    /// `NL80211_CMD_TRIGGER_SCAN` event.
    ScanStart,
    /// `NL80211_CMD_NEW_SCAN_RESULTS` event.
    NewScanResults,
    /// `NL80211_CMD_EXTERNAL_AUTH` event.
    ExternalAuth,
    /// `NL80211_CMD_SET_WOWLAN` wake notification.
    WowlanWakeup(Vec<Nl80211WowlanWakeup>),
    /// `NL80211_CMD_NOTIFY_CQM` event.
    CqmRssi(Nl80211CqmRssiEvent),
    /// `NL80211_CMD_SET_REKEY_OFFLOAD` notification: the driver/firmware
    /// rekeyed the GTK on its own.
    RekeyOffload(Nl80211EventRekeyOffload),
    /// Any unmodelled event, preserving its command and complete attributes.
    Unmodeled(Nl80211Message),
    /// A generic-netlink nl80211 message containing malformed known
    /// attributes. The original raw message and decode diagnostic are
    /// retained.
    Malformed(Nl80211MalformedEvent),
    /// A netlink ACK/NACK payload delivered on the unsolicited receiver.
    NetlinkError(ErrorMessage),
    /// A `NLMSG_OVERRUN` payload indicating lost netlink data.
    Overrun(Vec<u8>),
}

impl Nl80211Event {
    /// Parse a raw unsolicited netlink message into a typed event.
    ///
    /// The `NetlinkMessage<RawGenlMessage>` values come from the
    /// `UnboundedReceiver` returned by [`crate::new_connection`] or
    /// [`crate::new_multicast_connection`].
    /// Malformed generic-netlink messages and netlink error payloads are
    /// returned as diagnostic event variants instead of being logged and
    /// dropped. `None` is reserved for non-event control payloads such as
    /// `NLMSG_NOOP` and `NLMSG_DONE`.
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
                                Some(Nl80211Event::ConnectResult(attr_status(
                                    &nl_msg,
                                )))
                            }
                            Nl80211Command::Disconnect => {
                                Some(Nl80211Event::Disconnect(
                                    attr_reason(&nl_msg).into(),
                                ))
                            }
                            Nl80211Command::Deauthenticate => {
                                attr_frame_reason(&nl_msg)
                                    .map(Nl80211Event::Deauthenticated)
                                    .or(Some(Nl80211Event::Unmodeled(nl_msg)))
                            }
                            Nl80211Command::Disassociate => {
                                attr_frame_reason(&nl_msg)
                                    .map(Nl80211Event::Disassociated)
                                    .or(Some(Nl80211Event::Unmodeled(nl_msg)))
                            }
                            Nl80211Command::Frame => Some(
                                parse_frame_received(&nl_msg)
                                    .map(Nl80211Event::FrameReceived)
                                    .unwrap_or(Nl80211Event::Unmodeled(nl_msg)),
                            ),
                            Nl80211Command::FrameTxStatus => Some(
                                parse_frame_tx_status(&nl_msg)
                                    .map(Nl80211Event::FrameTxStatus)
                                    .unwrap_or(Nl80211Event::Unmodeled(nl_msg)),
                            ),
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
                                    Nl80211Event::ControlPortFrame(
                                        Ieee80211EapolFrame::parse(&frame),
                                    )
                                })
                            }
                            Nl80211Command::NotifyCqm => {
                                Some(parse_cqm(&nl_msg))
                            }
                            // The driver reports a GTK rekey it performed
                            // itself; without the replay counter there is
                            // nothing to sync, so it stays unmodelled.
                            Nl80211Command::SetRekeyOffload => {
                                parse_rekey_offload(&nl_msg)
                                    .map(Nl80211Event::RekeyOffload)
                                    .or(Some(Nl80211Event::Unmodeled(nl_msg)))
                            }
                            // The kernel also uses SET_WOWLAN as a wakeup
                            // notification; without the wakeup attribute
                            // (e.g. echoing our own trigger config) it
                            // stays an unmodelled event.
                            Nl80211Command::SetWowlan => {
                                attr_wowlan_wakeup(&nl_msg)
                                    .map(Nl80211Event::WowlanWakeup)
                                    .or(Some(Nl80211Event::Unmodeled(nl_msg)))
                            }
                            _ => Some(Nl80211Event::Unmodeled(nl_msg)),
                        }
                    }
                    Err(error) => {
                        Some(Nl80211Event::Malformed(Nl80211MalformedEvent {
                            message: raw_genlmsg,
                            error: error.to_string(),
                        }))
                    }
                }
            }
            NetlinkPayload::Error(error) => {
                Some(Nl80211Event::NetlinkError(error))
            }
            NetlinkPayload::Overrun(bytes) => {
                Some(Nl80211Event::Overrun(bytes))
            }
            _ => None,
        }
    }
}

fn attr_status(msg: &Nl80211Message) -> Ieee80211StatusCode {
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::StatusCode(code) => Some(*code),
            _ => None,
        })
        .unwrap_or(Ieee80211StatusCode::Success)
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
            Nl80211Attr::IfIndex(value) => event.if_index = Some(*value),
            Nl80211Attr::Wdev(value) => event.wdev = Some(*value),
            Nl80211Attr::WiphyFreq(value) => event.frequency_mhz = Some(*value),
            Nl80211Attr::WiphyFreqOffset(value) => {
                event.frequency_offset_khz = Some(*value)
            }
            Nl80211Attr::RxSignalDbm(value) => event.signal_dbm = Some(*value),
            Nl80211Attr::RxMgmtFlags(value) => {
                event.rx_mgmt_flags = Some(*value)
            }
            Nl80211Attr::TxHwTimestamp(value) => {
                event.tx_hw_timestamp = Some(*value)
            }
            Nl80211Attr::RxHwTimestamp(value) => {
                event.rx_hw_timestamp = Some(*value)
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
            Nl80211Attr::IfIndex(value) => event.if_index = Some(*value),
            Nl80211Attr::Wdev(value) => event.wdev = Some(*value),
            Nl80211Attr::Cookie(value) => event.cookie = Some(*value),
            Nl80211Attr::Ack => event.acknowledged = true,
            Nl80211Attr::TxHwTimestamp(value) => {
                event.tx_hw_timestamp = Some(*value)
            }
            Nl80211Attr::RxHwTimestamp(value) => {
                event.rx_hw_timestamp = Some(*value)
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

/// The BSSID and replay counter of a `NL80211_CMD_SET_REKEY_OFFLOAD`
/// notification. The kernel sends `NL80211_ATTR_MAC` for the BSSID and
/// the replay counter inside `NL80211_ATTR_REKEY_DATA`; a message
/// without either, or with a replay counter of the wrong size, carries
/// no usable rekey information.
fn parse_rekey_offload(
    msg: &Nl80211Message,
) -> Option<Nl80211EventRekeyOffload> {
    let bssid = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Mac(mac) => Some(*mac),
        _ => None,
    })?;
    let replay_ctr = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::RekeyData(nlas) => nlas.iter().find_map(|nla| match nla {
            Nl80211RekeyData::ReplayCtr(ctr) => ctr.as_slice().try_into().ok(),
            _ => None,
        }),
        _ => None,
    })?;
    Some(Nl80211EventRekeyOffload { bssid, replay_ctr })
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
    let mut status = attr_status(msg);
    let frame = attr_frame(msg)
        .and_then(|frame| Ieee80211AuthFrame::parse(&frame).ok());

    // The kernel may deliver the authentication result without a
    // NL80211_ATTR_STATUS_CODE, relying on the status code inside the
    // 802.11 authentication frame.
    if status == Ieee80211StatusCode::Success {
        if let Some(ref frame) = frame {
            status = frame.status_code();
        }
    }

    Nl80211Event::Authenticated(Nl80211EventAuthenticated { status, frame })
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
                Nl80211Attr::StatusCode(code) => Some(*code),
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

    Nl80211Event::Associated(Nl80211EventAssociated { status, ies })
}
