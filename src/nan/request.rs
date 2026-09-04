// SPDX-License-Identifier: MIT

use std::num::NonZeroU8;

use futures::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    nl80211_execute, Nl80211Attr, Nl80211BandTypes, Nl80211Command,
    Nl80211Error, Nl80211Handle, Nl80211Message,
};

use super::{Nl80211NanConfigAttr, Nl80211NanFunctionAttr};

/// Attributes for `NL80211_CMD_START_NAN`.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanStart {
    pub wdev: u64,
    pub master_preference: NonZeroU8,
    pub bands: Option<Nl80211BandTypes>,
    pub config: Option<Vec<Nl80211NanConfigAttr>>,
    pub extra_attributes: Vec<Nl80211Attr>,
}

impl Nl80211NanStart {
    pub fn new(wdev: u64, master_preference: NonZeroU8) -> Self {
        Self {
            wdev,
            master_preference,
            bands: None,
            config: None,
            extra_attributes: Vec::new(),
        }
    }
    pub fn bands(mut self, bands: Nl80211BandTypes) -> Self {
        self.bands = Some(bands);
        self
    }
    pub fn config(mut self, config: Vec<Nl80211NanConfigAttr>) -> Self {
        self.config = Some(config);
        self
    }
    pub fn raw_attribute(mut self, attribute: Nl80211Attr) -> Self {
        self.extra_attributes.push(attribute);
        self
    }
    pub fn attributes(self) -> Vec<Nl80211Attr> {
        let mut attrs = vec![
            Nl80211Attr::Wdev(self.wdev),
            Nl80211Attr::NanMasterPreference(self.master_preference.get()),
        ];
        if let Some(v) = self.bands {
            attrs.push(Nl80211Attr::Bands(v));
        }
        if let Some(v) = self.config {
            attrs.push(Nl80211Attr::NanConfig(v));
        }
        attrs.extend(self.extra_attributes);
        attrs
    }
}

/// Structurally valid `CHANGE_NAN_CONFIG` attributes, always including `WDEV`.
/// The UAPI says at least one of `NAN_MASTER_PREF` or `BANDS` is required
/// (include/uapi/linux/nl80211.h:1116-1127, torvalds 66498c75b4f8), but the
/// implementation also accepts `NAN_CONFIG` alone: `nl80211_parse_nan_conf()`
/// marks that nest as changed and `nl80211_nan_change_config()` rejects only a
/// request with no change flags (net/wireless/nl80211.c:16543-16593,
/// 17066-17088). This builder conservatively starts with master preference or
/// bands; callers needing the implementation-accepted config-only form can use
/// [`Nl80211NanHandle::raw`](super::Nl80211NanHandle::raw).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanChangeConfig {
    wdev: u64,
    master_preference: Option<NonZeroU8>,
    bands: Option<Nl80211BandTypes>,
    config: Option<Vec<Nl80211NanConfigAttr>>,
    extra_attributes: Vec<Nl80211Attr>,
}
impl Nl80211NanChangeConfig {
    pub fn master_preference(wdev: u64, value: NonZeroU8) -> Self {
        Self {
            wdev,
            master_preference: Some(value),
            bands: None,
            config: None,
            extra_attributes: Vec::new(),
        }
    }
    pub fn bands(wdev: u64, value: Nl80211BandTypes) -> Self {
        Self {
            wdev,
            master_preference: None,
            bands: Some(value),
            config: None,
            extra_attributes: Vec::new(),
        }
    }
    pub fn with_master_preference(mut self, value: NonZeroU8) -> Self {
        self.master_preference = Some(value);
        self
    }
    pub fn with_bands(mut self, value: Nl80211BandTypes) -> Self {
        self.bands = Some(value);
        self
    }
    pub fn config(mut self, value: Vec<Nl80211NanConfigAttr>) -> Self {
        self.config = Some(value);
        self
    }
    pub fn raw_attribute(mut self, value: Nl80211Attr) -> Self {
        self.extra_attributes.push(value);
        self
    }
    pub fn attributes(self) -> Vec<Nl80211Attr> {
        let mut attrs = vec![Nl80211Attr::Wdev(self.wdev)];
        if let Some(v) = self.master_preference {
            attrs.push(Nl80211Attr::NanMasterPreference(v.get()));
        }
        if let Some(v) = self.bands {
            attrs.push(Nl80211Attr::Bands(v));
        }
        if let Some(v) = self.config {
            attrs.push(Nl80211Attr::NanConfig(v));
        }
        attrs.extend(self.extra_attributes);
        attrs
    }
}

/// Legacy offloaded discovery-engine function request.
///
/// Do not use this on devices advertising `UserspaceDe`; such drivers expect
/// userspace frame exchange and normally return `EOPNOTSUPP` here.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanAddFunction {
    pub wdev: u64,
    pub function: Vec<Nl80211NanFunctionAttr>,
    pub extra_attributes: Vec<Nl80211Attr>,
}
impl Nl80211NanAddFunction {
    pub fn new(wdev: u64, function: Vec<Nl80211NanFunctionAttr>) -> Self {
        Self {
            wdev,
            function,
            extra_attributes: Vec::new(),
        }
    }
    pub fn raw_attribute(mut self, value: Nl80211Attr) -> Self {
        self.extra_attributes.push(value);
        self
    }
    pub fn service_response_filter(
        mut self,
        filter: super::Nl80211NanServiceResponseFilter,
    ) -> Self {
        self.function
            .push(Nl80211NanFunctionAttr::ServiceResponseFilter(
                filter.into_attributes(),
            ));
        self
    }
    pub fn attributes(self) -> Vec<Nl80211Attr> {
        let mut attrs = vec![
            Nl80211Attr::Wdev(self.wdev),
            Nl80211Attr::NanFunction(self.function),
        ];
        attrs.extend(self.extra_attributes);
        attrs
    }
}

/// Identity assigned by the kernel to a legacy offloaded-DE NAN function.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Nl80211NanAddFunctionResponse {
    pub cookie: u64,
    pub instance_id: u8,
}

impl Nl80211NanAddFunctionResponse {
    pub fn from_message(
        message: &Nl80211Message,
    ) -> Result<Self, &'static str> {
        if message.cmd != Nl80211Command::AddNanFunction {
            return Err("message is not an add-NAN-function response");
        }
        let cookie = message
            .attributes
            .iter()
            .find_map(|attr| match attr {
                Nl80211Attr::Cookie(value) => Some(*value),
                _ => None,
            })
            .ok_or("add-NAN-function response is missing its cookie")?;
        let instance_id = message
            .attributes
            .iter()
            .find_map(|attr| match attr {
                Nl80211Attr::NanFunction(function) => {
                    function.iter().find_map(|attr| match attr {
                        Nl80211NanFunctionAttr::InstanceId(value) => {
                            Some(*value)
                        }
                        _ => None,
                    })
                }
                _ => None,
            })
            .ok_or("add-NAN-function response is missing its instance ID")?;
        Ok(Self {
            cookie,
            instance_id,
        })
    }
}

/// Executable NAN netlink request. `message()` provides a raw message escape
/// hatch and makes command/attribute inspection possible before execution.
#[derive(Debug)]
pub struct Nl80211NanRequest {
    handle: Nl80211Handle,
    message: Nl80211Message,
}
impl Nl80211NanRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        cmd: Nl80211Command,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self {
            handle,
            message: Nl80211Message { cmd, attributes },
        }
    }
    pub fn message(&self) -> &Nl80211Message {
        &self.message
    }
    pub fn into_message(self) -> Nl80211Message {
        self.message
    }
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self {
            mut handle,
            message,
        } = self;
        nl80211_execute(&mut handle, message, NLM_F_REQUEST | NLM_F_ACK).await
    }
}
