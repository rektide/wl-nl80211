// SPDX-License-Identifier: MIT

//! Minimal construction of the generic nl80211 requests used by a NAN data
//! path. It deliberately does not implement NDP negotiation or rollback.

use std::num::NonZeroU8;

use anyhow::{Context, anyhow};
use futures_util::{StreamExt, TryStreamExt};
use wl_nl80211::{
    Ieee80211CipherSuite, Nl80211Command, Nl80211Event, Nl80211Iftype,
    Nl80211InterfaceId, Nl80211Key, Nl80211NanNdiStation, Nl80211NanNmiStation,
    Nl80211NanPeerSchedule, Nl80211NanStart, Nl80211NewInterface,
    Nl80211NewInterfaceResponseIdentity,
};

async fn build_data_path_requests(
    wiphy: u32,
    master_preference: NonZeroU8,
    peer_nmi: [u8; 6],
    peer_ndi: [u8; 6],
    committed_dw: u16,
    pairwise_key: Vec<u8>,
    cipher: Ieee80211CipherSuite,
) -> anyhow::Result<()> {
    let (connection, handle, mut unsolicited) = wl_nl80211::new_connection()?;
    tokio::spawn(connection);

    // Socket-owned NAN notifications arrive on this receiver. Drain it before
    // awaiting commands: later protocol work can depend on an event that would
    // otherwise sit unread while the command path waits for that work.
    let _event_drain = tokio::spawn(async move {
        while let Some(item) = unsolicited.next().await {
            match item {
                Ok((message, _address)) => {
                    match Nl80211Event::parse_detailed(message) {
                        Ok(event) => println!("{event:?}"),
                        Err(error) => eprintln!("{error}"),
                    }
                }
                Err(error) => {
                    eprintln!("{error}");
                    break;
                }
            }
        }
    });

    // The NMI is non-netdev and socket-owned. Its NEW_INTERFACE reply provides
    // the WDEV required by START_NAN and every later NMI operation.
    let mut replies = handle
        .interface()
        .add(
            Nl80211NewInterface::new(wiphy, Nl80211Iftype::Nan, "nan0".into())
                .socket_owner(true)
                .build(),
        )
        .execute_with_reply()
        .await;
    let nmi_reply = replies
        .try_next()
        .await?
        .context("NEW_INTERFACE returned no NMI identity")?;
    let nmi =
        Nl80211NewInterfaceResponseIdentity::from_message(&nmi_reply.payload)
            .map_err(anyhow::Error::msg)?;
    while replies.try_next().await?.is_some() {}

    let mut replies = handle
        .nan()
        .start(Nl80211NanStart::new(nmi.wdev, master_preference))
        .execute()
        .await;
    while replies.try_next().await?.is_some() {}

    // NDP negotiation belongs here. It provides the peer NMI/NDI addresses,
    // committed-DW value, and (for a secure NDP) already-derived key material
    // accepted as this function's arguments.

    // First add the peer's NMI station on the WDEV returned above. The kernel
    // associates the peer schedule and all later NDI stations with this peer.
    let nmi_station = handle.station().request(
        Nl80211Command::NewStation,
        Nl80211NanNmiStation::new(nmi.wdev, peer_nmi).build(),
    );

    // The NMI station must exist before its peer schedule is installed. Add
    // ULW/full-schedule fields here when negotiation supplied them.
    let peer_schedule = handle.nan().set_peer_schedule(
        nmi.wdev,
        Nl80211NanPeerSchedule::new(peer_nmi, committed_dw),
    );

    // NAN_DATA uses the generic interface lifecycle. Its NEW_INTERFACE reply
    // provides IFINDEX for rtnetlink, the NDI station, and NDI keys.
    let mut replies = handle
        .interface()
        .add(
            Nl80211NewInterface::new(
                wiphy,
                Nl80211Iftype::NanData,
                "ndi0".into(),
            )
            .build(),
        )
        .execute_with_reply()
        .await;
    let ndi_reply = replies
        .try_next()
        .await?
        .context("NEW_INTERFACE returned no NDI identity")?;
    let ndi =
        Nl80211NewInterfaceResponseIdentity::from_message(&ndi_reply.payload)
            .map_err(anyhow::Error::msg)?;
    let ndi_if_index = ndi
        .if_index
        .ok_or_else(|| anyhow!("NAN_DATA interface reply omitted IFINDEX"))?;
    while replies.try_next().await?.is_some() {}

    // Bring ndi_if_index up with rtnetlink before executing this request. The
    // NDI station then links the peer NDI address to the existing NMI station.
    let ndi_station = handle.station().request(
        Nl80211Command::NewStation,
        Nl80211NanNdiStation::new(ndi_if_index, peer_ndi, peer_nmi).build(),
    );

    // Install secure-NDP keys only after the NDI station exists. The checked
    // builder accepts key material derived by the protocol layer; it derives
    // no keys itself. Open NDP omits this request.
    let key = handle.connection().new_key(
        Nl80211Key::nan_pairwise(
            Nl80211InterfaceId::IfIndex(ndi_if_index),
            peer_ndi,
            pairwise_key,
            cipher,
        )
        .map_err(anyhow::Error::msg)?
        .build(),
    );

    // Execute these only after negotiation, in this order. Teardown reverses
    // the order and removes both stations before deleting their interfaces.
    let _dependency_ordered_requests =
        (nmi_station, peer_schedule, ndi_station, key);
    Ok(())
}

fn main() {
    // This example is compile-checked but deliberately does not touch a live
    // kernel. A real application awaits this flow with negotiated values.
    let _ = build_data_path_requests;
}
