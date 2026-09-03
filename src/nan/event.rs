// SPDX-License-Identifier: MIT

use crate::{Nl80211Attr, Nl80211Command, Nl80211Message};

use super::{
    Nl80211NanChannel, Nl80211NanFunctionAttr,
    Nl80211NanFunctionTerminationReason, Nl80211NanMatchAttr,
};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Nl80211NanEventSource {
    pub wiphy: u32,
    pub wdev: u64,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanNextDwEvent {
    pub source: Nl80211NanEventSource,
    pub frequency_mhz: u32,
    pub channel_attributes: Vec<Nl80211Attr>,
    pub message: Nl80211Message,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanClusterJoinedEvent {
    pub source: Nl80211NanEventSource,
    pub cluster_id: [u8; 6],
    pub new_cluster: bool,
    pub message: Nl80211Message,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanScheduleUpdateDoneEvent {
    pub source: Nl80211NanEventSource,
    pub success: bool,
    pub message: Nl80211Message,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanUlwUpdateEvent {
    pub source: Nl80211NanEventSource,
    /// Updated ULW data, or `None` when the device now publishes no ULW.
    ///
    /// This is an emitted-but-empty notification, not a parse failure:
    /// `cfg80211_nan_ulw_update()` includes `NL80211_ATTR_NAN_ULW` only when
    /// the kernel receives both a non-null `ulw` and a nonzero `ulw_len`.
    pub ulw: Option<Vec<u8>>,
    pub message: Nl80211Message,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanChannelEvacEvent {
    pub source: Nl80211NanEventSource,
    /// Evacuated chandef. Kernel events omit schedule-only `entry` and
    /// `rx_nss`; the complete original children remain in `message`.
    pub channel: Nl80211NanChannel,
    pub message: Nl80211Message,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanMatchEvent {
    pub source: Nl80211NanEventSource,
    pub cookie: u64,
    pub peer: [u8; 6],
    pub functions: Vec<Nl80211NanMatchAttr>,
    pub message: Nl80211Message,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanFunctionTerminatedEvent {
    pub source: Nl80211NanEventSource,
    pub cookie: u64,
    pub instance_id: u8,
    pub reason: Nl80211NanFunctionTerminationReason,
    pub message: Nl80211Message,
}

/// NAN-specific kernel event. Every variant retains the complete original
/// message so duplicate, metadata, and future attributes remain observable.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanEvent {
    NextDw(Nl80211NanNextDwEvent),
    ClusterJoined(Nl80211NanClusterJoinedEvent),
    ScheduleUpdateDone(Nl80211NanScheduleUpdateDoneEvent),
    UlwUpdate(Nl80211NanUlwUpdateEvent),
    ChannelEvac(Nl80211NanChannelEvacEvent),
    Match(Nl80211NanMatchEvent),
    FunctionTerminated(Nl80211NanFunctionTerminatedEvent),
}

impl Nl80211NanEvent {
    pub(crate) fn from_message(
        message: Nl80211Message,
    ) -> Result<Self, Nl80211Message> {
        let Some(source) = source(&message) else {
            return Err(message);
        };
        match message.cmd {
            Nl80211Command::NanNextDwNotification => {
                let Some(frequency_mhz) = find(&message, |attr| match attr {
                    Nl80211Attr::WiphyFreq(value) => Some(*value),
                    _ => None,
                }) else {
                    return Err(message);
                };
                let channel_attributes = message
                    .attributes
                    .iter()
                    .filter(|attr| is_channel_attr(attr))
                    .cloned()
                    .collect();
                Ok(Self::NextDw(Nl80211NanNextDwEvent {
                    source,
                    frequency_mhz,
                    channel_attributes,
                    message,
                }))
            }
            Nl80211Command::NanClusterJoined => {
                let Some(cluster_id) = find(&message, |attr| match attr {
                    Nl80211Attr::Mac(value) => Some(*value),
                    _ => None,
                }) else {
                    return Err(message);
                };
                let new_cluster = message
                    .attributes
                    .iter()
                    .any(|attr| matches!(attr, Nl80211Attr::NanNewCluster));
                Ok(Self::ClusterJoined(Nl80211NanClusterJoinedEvent {
                    source,
                    cluster_id,
                    new_cluster,
                    message,
                }))
            }
            Nl80211Command::NanSchedUpdateDone => {
                let success = message.attributes.iter().any(|attr| {
                    matches!(attr, Nl80211Attr::NanScheduleUpdateSuccess)
                });
                Ok(Self::ScheduleUpdateDone(
                    Nl80211NanScheduleUpdateDoneEvent {
                        source,
                        success,
                        message,
                    },
                ))
            }
            Nl80211Command::NanUlwUpdate => {
                let ulw = find(&message, |attr| match attr {
                    Nl80211Attr::NanUlw(value) => Some(value.clone()),
                    _ => None,
                });
                Ok(Self::UlwUpdate(Nl80211NanUlwUpdateEvent {
                    source,
                    ulw,
                    message,
                }))
            }
            Nl80211Command::NanChannelEvac => {
                let Some(channel_attributes) =
                    find(&message, |attr| match attr {
                        Nl80211Attr::NanChannel(value) => Some(value.clone()),
                        _ => None,
                    })
                else {
                    return Err(message);
                };
                let Ok(channel) = Nl80211NanChannel::parse(&channel_attributes)
                else {
                    return Err(message);
                };
                Ok(Self::ChannelEvac(Nl80211NanChannelEvacEvent {
                    source,
                    channel,
                    message,
                }))
            }
            Nl80211Command::NanMatch => {
                let Some(cookie) = find(&message, |attr| match attr {
                    Nl80211Attr::Cookie(value) => Some(*value),
                    _ => None,
                }) else {
                    return Err(message);
                };
                let Some(peer) = find(&message, |attr| match attr {
                    Nl80211Attr::Mac(value) => Some(*value),
                    _ => None,
                }) else {
                    return Err(message);
                };
                let Some(functions) = find(&message, |attr| match attr {
                    Nl80211Attr::NanMatch(value) => Some(value.clone()),
                    _ => None,
                }) else {
                    return Err(message);
                };
                Ok(Self::Match(Nl80211NanMatchEvent {
                    source,
                    cookie,
                    peer,
                    functions,
                    message,
                }))
            }
            Nl80211Command::DelNanFunction => {
                let Some(cookie) = find(&message, |attr| match attr {
                    Nl80211Attr::Cookie(value) => Some(*value),
                    _ => None,
                }) else {
                    return Err(message);
                };
                let function =
                    message.attributes.iter().find_map(|attr| match attr {
                        Nl80211Attr::NanFunction(value) => Some(value),
                        _ => None,
                    });
                let Some(instance_id) = function.and_then(|attrs| {
                    attrs.iter().find_map(|attr| match attr {
                        Nl80211NanFunctionAttr::InstanceId(value) => {
                            Some(*value)
                        }
                        _ => None,
                    })
                }) else {
                    return Err(message);
                };
                let Some(reason) = function.and_then(|attrs| {
                    attrs.iter().find_map(|attr| match attr {
                        Nl80211NanFunctionAttr::TerminationReason(value) => {
                            Some(*value)
                        }
                        _ => None,
                    })
                }) else {
                    return Err(message);
                };
                Ok(Self::FunctionTerminated(
                    Nl80211NanFunctionTerminatedEvent {
                        source,
                        cookie,
                        instance_id,
                        reason,
                        message,
                    },
                ))
            }
            _ => Err(message),
        }
    }

    pub fn message(&self) -> &Nl80211Message {
        match self {
            Self::NextDw(v) => &v.message,
            Self::ClusterJoined(v) => &v.message,
            Self::ScheduleUpdateDone(v) => &v.message,
            Self::UlwUpdate(v) => &v.message,
            Self::ChannelEvac(v) => &v.message,
            Self::Match(v) => &v.message,
            Self::FunctionTerminated(v) => &v.message,
        }
    }
}

fn source(message: &Nl80211Message) -> Option<Nl80211NanEventSource> {
    let wiphy = find(message, |attr| match attr {
        Nl80211Attr::Wiphy(value) => Some(*value),
        _ => None,
    })?;
    let wdev = find(message, |attr| match attr {
        Nl80211Attr::Wdev(value) => Some(*value),
        _ => None,
    })?;
    Some(Nl80211NanEventSource { wiphy, wdev })
}

fn find<T>(
    message: &Nl80211Message,
    f: impl FnMut(&Nl80211Attr) -> Option<T>,
) -> Option<T> {
    message.attributes.iter().find_map(f)
}

fn is_channel_attr(attr: &Nl80211Attr) -> bool {
    matches!(
        attr,
        Nl80211Attr::WiphyFreq(_)
            | Nl80211Attr::WiphyFreqOffset(_)
            | Nl80211Attr::ChannelWidth(_)
            | Nl80211Attr::CenterFreq1(_)
            | Nl80211Attr::CenterFreq2(_)
    )
}
