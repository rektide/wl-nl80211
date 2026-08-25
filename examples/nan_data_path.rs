// SPDX-License-Identifier: MIT

//! Minimal construction of the generic nl80211 requests used by a NAN data
//! path. It deliberately does not implement NDP negotiation or rollback.

use wl_nl80211::{Nl80211Handle, Nl80211InterfaceType, Nl80211NewInterface};

fn build_interface_requests(handle: &Nl80211Handle, wiphy: u32) {
    // The NMI is non-netdev and socket-owned. Its NEW_INTERFACE response gives
    // the WDEV used by START_NAN and NMI station operations.
    let _new_nmi = handle.interface().add(
        Nl80211NewInterface::new(
            wiphy,
            Nl80211InterfaceType::Nan,
            "nan0".into(),
        )
        .socket_owner(true)
        .build(),
    );

    // NAN_DATA is the generic NEW_INTERFACE lifecycle. Read IFINDEX from the
    // response, then bring the netdev up with rtnetlink, not wl-nl80211.
    let _new_ndi = handle.interface().add(
        Nl80211NewInterface::new(
            wiphy,
            Nl80211InterfaceType::NanData,
            "ndi0".into(),
        )
        .build(),
    );

    // Kernel dependency order after NDP negotiation: add the NMI station,
    // install its peer schedule, then add the NDI station. Teardown reverses
    // that order; remove stations before DEL_INTERFACE.
}

fn main() {
    // This example only demonstrates request construction and needs no live
    // kernel. A real application passes its connected handle here.
    let _ = build_interface_requests;
}
