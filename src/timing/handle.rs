// SPDX-License-Identifier: MIT

use crate::{Nl80211Attr, Nl80211Handle, Nl80211HwTimestampRequest};

/// Generic management-frame timing operations.
#[derive(Clone, Debug)]
pub struct Nl80211TimingHandle {
    handle: Nl80211Handle,
}

impl Nl80211TimingHandle {
    pub(crate) fn new(handle: Nl80211Handle) -> Self {
        Self { handle }
    }

    /// Enable or disable TM/FTM hardware timestamps for a peer or all peers.
    ///
    /// Use [`Nl80211HwTimestamp`](crate::Nl80211HwTimestamp) to construct
    /// attributes, or supply raw attributes for forward compatibility. The
    /// kernel validates netdev identity, permissions, state and capabilities.
    pub fn set_hw_timestamp(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211HwTimestampRequest {
        Nl80211HwTimestampRequest::new(self.handle.clone(), attributes)
    }
}
