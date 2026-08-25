// SPDX-License-Identifier: MIT

use crate::{Nl80211Attr, Nl80211Command, Nl80211Message};

/// NAN-specific kernel event. Every variant retains the complete original
/// message so duplicate, metadata, and future attributes remain observable.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanEvent {
    NextDw(Nl80211Message),
    ClusterJoined(Nl80211Message),
    ScheduleUpdateDone(Nl80211Message),
    UlwUpdate(Nl80211Message),
    ChannelEvac(Nl80211Message),
    Match(Nl80211Message),
    FunctionTerminated(Nl80211Message),
}

impl Nl80211NanEvent {
    pub(crate) fn from_message(
        message: Nl80211Message,
    ) -> Result<Self, Nl80211Message> {
        Ok(match message.cmd {
            Nl80211Command::NanNextDwNotification => Self::NextDw(message),
            Nl80211Command::NanClusterJoined => Self::ClusterJoined(message),
            Nl80211Command::NanSchedUpdateDone => {
                Self::ScheduleUpdateDone(message)
            }
            Nl80211Command::NanUlwUpdate => Self::UlwUpdate(message),
            Nl80211Command::NanChannelEvac => Self::ChannelEvac(message),
            Nl80211Command::NanMatch => Self::Match(message),
            Nl80211Command::DelNanFunction if is_termination(&message) => {
                Self::FunctionTerminated(message)
            }
            _ => return Err(message),
        })
    }

    pub fn message(&self) -> &Nl80211Message {
        match self {
            Self::NextDw(v)
            | Self::ClusterJoined(v)
            | Self::ScheduleUpdateDone(v)
            | Self::UlwUpdate(v)
            | Self::ChannelEvac(v)
            | Self::Match(v)
            | Self::FunctionTerminated(v) => v,
        }
    }
}

fn is_termination(message: &Nl80211Message) -> bool {
    message.attributes.iter().any(|attr| match attr {
        Nl80211Attr::NanFunction(attrs) => attrs.iter().any(|attr| {
            matches!(
                attr,
                super::Nl80211NanFunctionAttr::InstanceId(_)
                    | super::Nl80211NanFunctionAttr::TerminationReason(_)
            )
        }),
        _ => false,
    })
}
