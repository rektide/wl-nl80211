// SPDX-License-Identifier: MIT

// AUTHORITY: src/timing/mod.rs, torvalds/linux
// df2908090cda368b01ff43709f51890076c56157. These are source-derived vectors,
// not captures. Compile-time C enum extraction from nl80211.h verified the
// IDs against WIPHY=1, IFINDEX=3, FRAME=51, CQM=94 and command anchors
// 37/63/74. Independent Python struct.pack('<HH', 4 + len(payload), kind) +
// payload + zero padding generated these NLAs; our Rust emitter was not the
// oracle. nl80211.c:1053,19227-19248,20570-20575: flag, optional MAC,
// REQUEST/ACK; nl80211.h:1324-1332,2928-2953: TM/FTM command and u64 device
// nanoseconds.

use netlink_packet_core::{
    DecodeError, DefaultNla, Emitable, ErrorMessage, NLM_F_ACK, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload, Nla, NlaBuffer, Parseable,
};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211HwTimestamp,
    Nl80211InterfaceId, Nl80211Message,
};

use super::assert_attributes_fixture;

const PEER: [u8; 6] = [2, 0, 0, 0, 0, 9];

#[test]
fn hw_timestamp_peer_and_all_peer_enable_disable_wire() {
    let peer_enabled = [
        0x08, 0x00, 0x03, 0x00, 0x07, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x04, 0x00, 0x44, 0x01,
    ];
    assert_attributes_fixture(
        Nl80211HwTimestamp::new(7, true).peer(Some(PEER)).build(),
        &peer_enabled,
    );
    assert_attributes_fixture(
        Nl80211HwTimestamp::new(7, false).peer(Some(PEER)).build(),
        &peer_enabled[..20],
    );
    assert_attributes_fixture(
        Nl80211HwTimestamp::new(7, true).build(),
        &[
            0x08, 0x00, 0x03, 0x00, 0x07, 0x00, 0x00, 0x00, 0x04, 0x00, 0x44,
            0x01,
        ],
    );
    assert_attributes_fixture(
        Nl80211HwTimestamp::new(7, false).build(),
        &peer_enabled[..8],
    );
    assert_eq!(324, Nl80211Attr::HwTimestampEnabled.kind());
}

#[test]
fn hw_timestamp_builder_replaces_identity_peer_and_flag() {
    // __cfg80211_wdev_from_attrs() accepts either ID (nl80211.c:68-135).
    // pre-doit still requires a netdev and UP state (19482-19511). Codec tests
    // cannot prove an arbitrary WDEV resolves to a live netdev.
    let attributes = Nl80211HwTimestamp::new(7, false)
        .interface_id(Nl80211InterfaceId::Wdev(0x0102_0304_0506_0708))
        .peer(Some([3; 6]))
        .peer(Some(PEER))
        .enabled(true)
        .enabled(true)
        .build();
    assert_attributes_fixture(
        attributes,
        &[
            0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00,
            0x00, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03,
            0x02, 0x01, 0x04, 0x00, 0x44, 0x01,
        ],
    );
    assert_eq!(
        vec![Nl80211Attr::IfIndex(8)],
        Nl80211HwTimestamp::for_interface(Nl80211InterfaceId::Wdev(9), true)
            .peer(Some(PEER))
            .peer(None)
            .enabled(false)
            .if_index(8)
            .build()
    );
}

#[test]
fn hw_timestamp_full_request_from_kernel_source() {
    // Family ID 0x32 is illustrative, not a fixed nl80211 family number.
    let raw = [
        0x2c, 0x00, 0x00, 0x00, 0x32, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x99, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0x07, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x09, 0x00, 0x00, 0x04, 0x00, 0x44, 0x01,
    ];
    let parsed =
        NetlinkMessage::<GenlMessage<Nl80211Message>>::deserialize(raw)
            .unwrap();
    assert_eq!(NLM_F_REQUEST | NLM_F_ACK, parsed.header.flags);
    let NetlinkPayload::InnerMessage(genl) = &parsed.payload else {
        panic!("not a generic-netlink request")
    };
    assert_eq!(153, genl.header.cmd);
    assert_eq!(Nl80211Command::SetHwTimestamp, genl.payload.cmd);
    assert_eq!(
        Nl80211HwTimestamp::new(7, true)
            .peer(Some(PEER))
            .into_message(),
        genl.payload
    );
    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(raw.as_slice(), emitted);
}

#[test]
fn hw_timestamp_flag_rejects_boolean_and_other_payloads() {
    for payload in [vec![0], vec![1], vec![0; 4], vec![1; 8]] {
        let attribute = DefaultNla::new(324, payload);
        let mut raw = Vec::new();
        attribute.emit(&mut raw).unwrap();
        assert!(Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).is_err());
    }
}

#[test]
fn timing_scalar_widths_and_unknown_attributes() {
    // nl80211_send_wiphy(), case 16: MAX_HW_TIMESTAMP_PEERS is emitted as
    // u16 only when nonzero (nl80211.c:3692-3695). Missing is not encoded zero.
    assert_attributes_fixture(
        vec![Nl80211Attr::MaxHwTimestampPeers(u16::MAX)],
        &[0x06, 0x00, 0x43, 0x01, 0xff, 0xff, 0x00, 0x00],
    );
    assert_attributes_fixture(
        vec![Nl80211Attr::TxHwTimestamp(0xf102_0304_0506_0708)],
        &[
            0x0c, 0x00, 0x3f, 0x01, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02,
            0xf1,
        ],
    );
    assert_attributes_fixture(
        vec![Nl80211Attr::RxHwTimestamp(0xf102_0304_0506_0708)],
        &[
            0x0c, 0x00, 0x40, 0x01, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02,
            0xf1,
        ],
    );
    for (kind, valid_len) in [(319, 8), (320, 8), (323, 2)] {
        for len in [0, valid_len - 1, valid_len + 1] {
            let attribute = DefaultNla::new(kind, vec![0; len]);
            let mut raw = Vec::new();
            attribute.emit(&mut raw).unwrap();
            assert!(
                Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).is_err()
            );
        }
    }
    // Synthetic future attribute, retained rather than turned into a flag or
    // discarded. Existing event.rs fixtures cover optional frame/ACK times
    // present and absent in both RX and TX-status messages.
    assert_attributes_fixture(
        vec![Nl80211Attr::Other(DefaultNla::new(400, vec![9]))],
        &[0x05, 0x00, 0x90, 0x01, 0x09, 0x00, 0x00, 0x00],
    );
}

fn response_item(
    message: Result<NetlinkMessage<GenlMessage<Nl80211Message>>, Nl80211Error>,
) -> Result<GenlMessage<Nl80211Message>, Nl80211Error> {
    // The same response adapter used by nl80211_execute, not a live request.
    let request = NetlinkMessage::from(GenlMessage::from_payload(
        Nl80211HwTimestamp::new(7, false).into_message(),
    ));
    Ok(try_nl80211!(message, &request))
}

#[test]
fn timing_request_response_adapter_preserves_errors_and_replies() {
    for errno in [-1, -22, -95, -100] {
        let mut error = ErrorMessage::default();
        error.code = errno;
        error.original_request = vec![1, 2, 3, 4];
        let message = NetlinkMessage::new(
            Default::default(),
            NetlinkPayload::Error(error.clone()),
        );
        let Err(Nl80211Error::NetlinkError { error: actual, .. }) =
            response_item(Ok(message))
        else {
            panic!("lost kernel error")
        };
        assert_eq!(error.code, actual.code);
        assert!(actual.original_request.is_empty());
    }
    let reply = GenlMessage::from_payload(
        Nl80211HwTimestamp::new(7, false).into_message(),
    );
    assert_eq!(
        reply,
        response_item(Ok(NetlinkMessage::from(reply.clone()))).unwrap()
    );
    assert!(matches!(
        response_item(Err(Nl80211Error::DecodeFailed(DecodeError::from(
            "malformed response"
        )))),
        Err(Nl80211Error::DecodeFailed(_))
    ));
    assert!(matches!(
        response_item(Ok(NetlinkMessage::new(
            Default::default(),
            NetlinkPayload::Noop,
        ))),
        Err(Nl80211Error::UnexpectedMessage(_))
    ));
}

#[cfg(feature = "tokio_socket")]
#[tokio::test]
async fn timing_handle_raw_attributes_and_closed_connection_error() {
    use futures_util::TryStreamExt;

    let (connection, handle, unsolicited) = crate::new_connection().unwrap();
    // Never poll the connection: no family lookup or radio request is sent.
    drop(connection);
    drop(unsolicited);
    let raw = vec![Nl80211Attr::Other(DefaultNla::new(400, vec![9]))];
    let request = handle.timing().set_hw_timestamp(raw.clone());
    assert_eq!(Nl80211Command::SetHwTimestamp, request.message().cmd);
    assert_eq!(raw, request.into_message().attributes);
    let mut replies = handle
        .timing()
        .set_hw_timestamp(Nl80211HwTimestamp::new(7, false).build())
        .execute()
        .await;
    assert!(matches!(
        replies.try_next().await,
        Err(Nl80211Error::RequestFailed(_))
    ));
    assert!(replies.try_next().await.unwrap().is_none());
}

#[test]
fn timing_explicitly_forwarded_success_ack_uses_shared_error_contract() {
    // netlink-proto rc4 suppresses successful ACKs by default.
    // Opting to forward them still exposes them as ErrorMessage payloads;
    // the high-level shared adapter doesn't treat them as receipts.
    let mut ack = ErrorMessage::default();
    ack.original_request = vec![1, 2, 3, 4];
    let result = response_item(Ok(NetlinkMessage::new(
        Default::default(),
        NetlinkPayload::Error(ack.clone()),
    )));
    let Err(Nl80211Error::NetlinkError { error: actual, .. }) = result else {
        panic!("forwarded ACK no longer follows the shared adapter contract")
    };
    assert_eq!(0, actual.code);
    assert!(actual.original_request.is_empty());
}
