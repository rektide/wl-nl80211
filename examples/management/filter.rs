// SPDX-License-Identifier: MIT

use anyhow::{ensure, Context};
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "tokio_socket", test))]
use wl_nl80211::{Nl80211Attr, Nl80211InterfaceId, Nl80211RegisterFrame};

use super::record::{FrameView, U64};

// AUTHORITY: Linux 66498c75b4f8017f62d720d9b59675bdf3abce91,
// include/linux/ieee80211.h:1848,1855,1894,1991-1992; management subtype
// ACTION=0xd0. cfg80211_rx_mgmt_ext() compares FRAME_MATCH to the body AFTER
// ieee80211_hdrlen(), not to frame control, addresses, or a radiotap header.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Preset {
    FtmRequest,
    FtmResponse,
    TmResponse,
}

impl Preset {
    pub fn prefix(self) -> Vec<u8> {
        match self {
            Self::FtmRequest => vec![4, 32],
            Self::FtmResponse => vec![4, 33],
            Self::TmResponse => vec![11, 1],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Interface {
    IfIndex(u32),
    Wdev(U64),
}

impl Interface {
    #[cfg(any(feature = "tokio_socket", test))]
    pub fn id(&self) -> Nl80211InterfaceId {
        match self {
            Self::IfIndex(value) => Nl80211InterfaceId::IfIndex(*value),
            Self::Wdev(value) => Nl80211InterfaceId::Wdev(value.0),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub interface: Interface,
    pub frame_type: u16,
    pub body_prefix_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Selection {
    Match,
    DifferentInterface,
    DifferentFrame,
    Indeterminate,
}

impl Filter {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            match self.interface {
                Interface::IfIndex(v) => v != 0,
                Interface::Wdev(v) => v.0 != 0,
            },
            "interface identity must be nonzero"
        );
        ensure!(
            self.frame_type & !0x00f0 == 0,
            "frame type must be management type/subtype only (e.g. 0x00d0)"
        );
        let prefix = hex::decode(&self.body_prefix_hex)
            .context("invalid frame body prefix hex")?;
        ensure!(
            (1..=64).contains(&prefix.len()),
            "explicit nonempty body prefix of 1..64 bytes required"
        );
        Ok(())
    }

    #[cfg(any(feature = "tokio_socket", test))]
    pub fn attributes(&self) -> Vec<Nl80211Attr> {
        Nl80211RegisterFrame::for_interface(self.interface.id())
            .frame_type(self.frame_type)
            .frame_match(
                hex::decode(&self.body_prefix_hex).expect("validated filter"),
            )
            .build()
    }

    pub fn select(&self, frame: Option<&FrameView>) -> Selection {
        let Some(frame) = frame else {
            return Selection::Indeterminate;
        };
        let same = match self.interface {
            Interface::IfIndex(id) => frame.if_index.map(|v| v == id),
            Interface::Wdev(id) => frame.wdev.map(|v| v == id),
        };
        match same {
            None => return Selection::Indeterminate,
            Some(false) => return Selection::DifferentInterface,
            Some(true) => {}
        }
        let bytes = match hex::decode(&frame.frame_hex) {
            Ok(v) => v,
            Err(_) => return Selection::Indeterminate,
        };
        if bytes.len() < 24 {
            return Selection::Indeterminate;
        }
        let fc = u16::from_le_bytes([bytes[0], bytes[1]]);
        if fc & 0x0003 != 0 {
            return Selection::Indeterminate;
        }
        if fc & 0x00fc != self.frame_type {
            return Selection::DifferentFrame;
        }
        // Management ORDER adds HT-control, net/wireless/util.c:506-529.
        let header_len = if fc & 0x8000 != 0 { 28 } else { 24 };
        let Some(body) = bytes.get(header_len..) else {
            return Selection::Indeterminate;
        };
        let prefix =
            hex::decode(&self.body_prefix_hex).expect("validated filter");
        // A truncated body is not proof of a different frame. Retain it as
        // indeterminate diagnostic evidence rather than silently filtering it.
        if body.len() < prefix.len() {
            return Selection::Indeterminate;
        }
        if body.starts_with(&prefix) {
            Selection::Match
        } else {
            Selection::DifferentFrame
        }
    }
}
