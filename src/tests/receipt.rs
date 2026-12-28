// SPDX-License-Identifier: MIT

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_util::{FutureExt, StreamExt, TryStreamExt, stream};
use genetlink::RawGenlMessage;
use netlink_packet_core::{
    DoneMessage, ErrorMessage, ExtendedAckAttribute, NLM_F_ACK, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_MULTIPART, NLM_F_REQUEST, NetlinkHeader,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_generic::{
    GenlCtrlAttr, GenlCtrlCmd, GenlCtrlMessage, GenlHeader, GenlMessage,
};
use netlink_proto::{
    NetlinkCodec, NetlinkMessageCodec, NetlinkProtoError,
    NetlinkUnsolicitedStream, from_socket,
    sys::{AsyncSocket, Socket, SocketAddr},
};

use crate::{
    ErrorKind, Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle,
    Nl80211Iftype, Nl80211Message, Nl80211ReceiptError, Nl80211ReceiptOptions,
    Nl80211RequestScope, Nl80211WiphyParsed, collect_ack_receipt,
    collect_ack_receipt_supervised, collect_ack_receipt_until,
    collect_dump_receipt, collect_dump_receipt_supervised,
    collect_dump_receipt_until, enable_receipt_forwarding,
};

const TEST_NL80211_FAMILY_ID: u16 = 0x001b;
const TEST_CLIENT_PORT: u32 = 4242;
const NLMSG_OVERRUN: u16 = 4;
const EPERM: i32 = 1;
const EBUSY: i32 = 16;
const ENOBUFS: i32 = 105;

type ScriptedResponder = Box<
    dyn FnMut(
            NetlinkMessage<RawGenlMessage>,
            &mut VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
        ) + Send,
>;

struct ScriptedSocketState {
    outgoing: Vec<(Vec<u8>, SocketAddr)>,
    incoming: VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
    responder: ScriptedResponder,
    recv_waker: Option<Waker>,
}

#[derive(Clone)]
struct ScriptedSocketControl {
    state: Arc<Mutex<ScriptedSocketState>>,
}

impl ScriptedSocketControl {
    fn push_incoming(&self, item: io::Result<(Vec<u8>, SocketAddr)>) {
        let mut state = self.state.lock().unwrap();
        state.incoming.push_back(item);
        if let Some(waker) = state.recv_waker.take() {
            waker.wake();
        }
    }

    fn outgoing_messages(&self) -> Vec<NetlinkMessage<RawGenlMessage>> {
        let state = self.state.lock().unwrap();
        state
            .outgoing
            .iter()
            .filter_map(|(bytes, _)| {
                NetlinkCodec::decode::<RawGenlMessage>(bytes)
                    .unwrap()
                    .map(|(msg, _)| msg)
            })
            .collect()
    }
}

struct ScriptedSocket {
    state: Arc<Mutex<ScriptedSocketState>>,
}

impl ScriptedSocket {
    fn new<F>(mut on_nl80211: F) -> (Self, ScriptedSocketControl)
    where
        F: FnMut(
                NetlinkMessage<RawGenlMessage>,
                &mut VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
            ) + Send
            + 'static,
    {
        let responder: ScriptedResponder = Box::new(move |req, incoming| {
            let seq = req.header.sequence_number;
            if req.header.message_type == GenlCtrlMessage::FAMILY_ID {
                incoming.push_back(Ok((
                    encode_nlctrl_family_reply(seq, TEST_CLIENT_PORT),
                    SocketAddr::new(0, 0),
                )));
                return;
            }
            on_nl80211(req, incoming);
        });

        let state = Arc::new(Mutex::new(ScriptedSocketState {
            outgoing: Vec::new(),
            incoming: VecDeque::new(),
            responder,
            recv_waker: None,
        }));
        (
            Self {
                state: state.clone(),
            },
            ScriptedSocketControl { state },
        )
    }
}

impl AsyncSocket for ScriptedSocket {
    fn socket_ref(&self) -> &Socket {
        unimplemented!("ScriptedSocket is fully offline without a kernel fd")
    }

    fn from_socket(_socket: Socket) -> io::Result<Self> {
        unimplemented!("ScriptedSocket is constructed via ScriptedSocket::new")
    }

    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_send_to(
        &self,
        _cx: &mut Context<'_>,
        buf: &[u8],
        addr: &SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        state.outgoing.push((buf.to_vec(), *addr));

        let mut offset = 0;
        while let Some((msg, consumed)) =
            NetlinkCodec::decode::<RawGenlMessage>(&buf[offset..]).unwrap()
        {
            offset += consumed;
            let ScriptedSocketState {
                incoming,
                responder,
                ..
            } = &mut *state;
            responder(msg, incoming);
        }

        if !state.incoming.is_empty() {
            if let Some(waker) = state.recv_waker.take() {
                waker.wake();
            }
        }

        Poll::Ready(Ok(buf.len()))
    }

    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut state = self.state.lock().unwrap();
        match state.incoming.pop_front() {
            Some(Ok((datagram, addr))) => {
                buf[..datagram.len()].copy_from_slice(&datagram);
                Poll::Ready(Ok((datagram.len(), addr)))
            }
            Some(Err(err)) => Poll::Ready(Err(err)),
            None => {
                state.recv_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_recv_from_full(
        &self,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
        Poll::Pending
    }
}

fn spawn_scripted_connection<F>(
    forward_receipts: bool,
    on_nl80211: F,
) -> (
    tokio::task::JoinHandle<Result<(), NetlinkProtoError>>,
    Nl80211Handle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
    ScriptedSocketControl,
)
where
    F: FnMut(
            NetlinkMessage<RawGenlMessage>,
            &mut VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
        ) + Send
        + 'static,
{
    let (socket, control) = ScriptedSocket::new(on_nl80211);
    let (mut conn, conn_handle, unsolicited) =
        from_socket::<RawGenlMessage, ScriptedSocket>(socket);
    if forward_receipts {
        enable_receipt_forwarding(&mut conn);
    }
    let task = tokio::spawn(conn);
    (task, Nl80211Handle::from(conn_handle), unsolicited, control)
}

fn encode_raw(msg: &NetlinkMessage<RawGenlMessage>) -> Vec<u8> {
    let mut buf = Vec::new();
    NetlinkCodec::encode(msg, &mut buf).unwrap();
    buf
}

fn encode_nlctrl_family_reply(seq: u32, port: u32) -> Vec<u8> {
    let genl = GenlMessage::from_payload(GenlCtrlMessage::new(
        GenlCtrlCmd::NewFamily,
        vec![
            GenlCtrlAttr::FamilyName("nl80211".to_string()),
            GenlCtrlAttr::FamilyId(TEST_NL80211_FAMILY_ID),
        ],
    ));
    let raw = RawGenlMessage::from_genlmsg(genl).unwrap();
    let mut header = NetlinkHeader::default();
    header.sequence_number = seq;
    header.port_number = port;
    encode_raw(&NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(raw),
    ))
}

fn nl80211_envelope(
    seq: u32,
    port: u32,
    flags: u16,
    msg: Nl80211Message,
) -> NetlinkMessage<GenlMessage<Nl80211Message>> {
    let mut genl = GenlMessage::from_payload(msg);
    genl.set_resolved_family_id(TEST_NL80211_FAMILY_ID);
    let mut header = NetlinkHeader::default();
    header.sequence_number = seq;
    header.port_number = port;
    header.flags = flags;
    NetlinkMessage::new(header, NetlinkPayload::InnerMessage(genl))
}

fn encode_nl80211_reply(
    seq: u32,
    port: u32,
    flags: u16,
    msg: Nl80211Message,
) -> Vec<u8> {
    let mut genl = GenlMessage::from_payload(msg);
    genl.set_resolved_family_id(TEST_NL80211_FAMILY_ID);
    let raw = RawGenlMessage::from_genlmsg(genl).unwrap();
    let mut header = NetlinkHeader::default();
    header.sequence_number = seq;
    header.port_number = port;
    header.flags = flags;
    encode_raw(&NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(raw),
    ))
}

fn encode_malformed_nl80211_reply(seq: u32, port: u32, flags: u16) -> Vec<u8> {
    // Valid 4-byte GenlHeader for NL80211_CMD_NEW_INTERFACE (7), followed by a
    // truncated NLA header (length claims 20 bytes, only 4 bytes present).
    let raw = RawGenlMessage::new(
        GenlHeader {
            cmd: u8::from(Nl80211Command::NewInterface),
            version: 1,
        },
        vec![0x14, 0x00, 0x03, 0x00],
        TEST_NL80211_FAMILY_ID,
    );
    let mut header = NetlinkHeader::default();
    header.sequence_number = seq;
    header.port_number = port;
    header.flags = flags;
    encode_raw(&NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(raw),
    ))
}

fn encode_done(seq: u32, port: u32, flags: u16, done: DoneMessage) -> Vec<u8> {
    let mut header = NetlinkHeader::default();
    header.sequence_number = seq;
    header.port_number = port;
    header.flags = flags;
    encode_raw(&NetlinkMessage::new(header, NetlinkPayload::Done(done)))
}

fn encode_error(
    seq: u32,
    port: u32,
    flags: u16,
    error: ErrorMessage,
) -> Vec<u8> {
    let mut header = NetlinkHeader::default();
    header.sequence_number = seq;
    header.port_number = port;
    header.flags = flags;
    encode_raw(&NetlinkMessage::new(header, NetlinkPayload::Error(error)))
}

fn encode_overrun(seq: u32, port: u32) -> Vec<u8> {
    let mut header = NetlinkHeader::default();
    header.sequence_number = seq;
    header.port_number = port;
    header.message_type = NLMSG_OVERRUN;
    encode_raw(&NetlinkMessage::new(
        header,
        NetlinkPayload::Overrun(vec![0xde, 0xad, 0xbe, 0xef]),
    ))
}

fn sample_nmi_message() -> Nl80211Message {
    Nl80211Message::new(
        Nl80211Command::NewInterface,
        vec![
            Nl80211Attr::Wiphy(0),
            Nl80211Attr::Wdev(0x1_0000_0001),
            Nl80211Attr::Iftype(Nl80211Iftype::Nan),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Nl80211Attr::Generation(5),
        ],
    )
}

fn sample_ndi_message() -> Nl80211Message {
    Nl80211Message::new(
        Nl80211Command::NewInterface,
        vec![
            Nl80211Attr::Wiphy(0),
            Nl80211Attr::Wdev(0x1_0000_0002),
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::IfName("ndi0".to_string()),
            Nl80211Attr::Iftype(Nl80211Iftype::NanData),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x01]),
            Nl80211Attr::Generation(5),
        ],
    )
}

fn sample_wiphy_chunk_1() -> Nl80211Message {
    Nl80211Message::new(
        Nl80211Command::NewWiphy,
        vec![
            Nl80211Attr::Wiphy(0),
            Nl80211Attr::WiphyName("phy0".to_string()),
            Nl80211Attr::Generation(9),
            Nl80211Attr::MaxNumScanSsids(4),
        ],
    )
}

fn sample_wiphy_chunk_2() -> Nl80211Message {
    Nl80211Message::new(
        Nl80211Command::NewWiphy,
        vec![
            Nl80211Attr::Wiphy(0),
            Nl80211Attr::WiphyName("phy0".to_string()),
            Nl80211Attr::Generation(9),
            Nl80211Attr::SupportedIftypes(vec![
                Nl80211Iftype::Station,
                Nl80211Iftype::Nan,
            ]),
        ],
    )
}

#[tokio::test]
async fn get_interface_dump_receipt_preserves_ordered_envelopes_and_scope() {
    let (task, handle, _unsolicited, control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            assert_eq!(
                req.header.flags & (NLM_F_REQUEST | NLM_F_DUMP),
                NLM_F_REQUEST | NLM_F_DUMP
            );
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_ndi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
        });

    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let receipt = handle
        .request_dump_receipt(
            req,
            Nl80211ReceiptOptions::new().with_expected_port(TEST_CLIENT_PORT),
        )
        .await
        .expect("GET_INTERFACE dump receipt should succeed");

    // Sequence 1 was CTRL_CMD_GETFAMILY; sequence 2 is GET_INTERFACE.
    assert_eq!(
        receipt.scope,
        Nl80211RequestScope {
            sequence_number: 2,
            port_number: TEST_CLIENT_PORT,
        }
    );
    assert!(receipt.is_zero_code_done());
    assert!(!receipt.is_no_code_done());
    assert_eq!(receipt.done.code, Some(0));
    assert_eq!(receipt.done_header.sequence_number, 2);
    assert_eq!(receipt.done_header.port_number, TEST_CLIENT_PORT);
    assert_eq!(receipt.messages.len(), 2);
    assert_eq!(receipt.messages[0].header.flags, NLM_F_MULTIPART);
    assert_eq!(receipt.messages[1].header.flags, NLM_F_MULTIPART);

    let inner: Vec<_> = receipt.inner_messages().cloned().collect();
    assert_eq!(inner, vec![sample_nmi_message(), sample_ndi_message()]);

    let outgoing = control.outgoing_messages();
    assert_eq!(outgoing.len(), 2);
    assert_eq!(outgoing[1].header.message_type, TEST_NL80211_FAMILY_ID);

    task.abort();
}

#[tokio::test]
async fn split_get_wiphy_dump_receipt_preserves_order_then_coalesces() {
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            let NetlinkPayload::InnerMessage(raw) = &req.payload else {
                panic!("expected InnerMessage");
            };
            let parsed =
                raw.parse_into_genlmsg::<Nl80211Message>().unwrap().payload;
            assert_eq!(parsed.cmd, Nl80211Command::GetWiphy);
            assert!(parsed.attributes.contains(&Nl80211Attr::SplitWiphyDump));

            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_wiphy_chunk_1(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_wiphy_chunk_2(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
        });

    let req = handle.wiphy().get().to_netlink_message();
    let receipt = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect("split GET_WIPHY dump receipt should succeed");

    assert_eq!(receipt.messages.len(), 2);
    assert_eq!(receipt.scope.sequence_number, 2);
    assert!(receipt.is_zero_code_done());

    let coalesced =
        Nl80211WiphyParsed::coalesce_messages(receipt.into_inner_messages());
    assert_eq!(coalesced.len(), 1);
    assert_eq!(coalesced[0].wiphy, Some(0));
    assert_eq!(coalesced[0].wiphy_name.as_deref(), Some("phy0"));
    assert_eq!(coalesced[0].max_num_scan_ssids, Some(4));
    assert_eq!(
        coalesced[0].supported_iftypes,
        vec![Nl80211Iftype::Station, Nl80211Iftype::Nan]
    );

    task.abort();
}

#[tokio::test]
async fn dump_receipt_accepts_no_code_done_and_rejects_interrupted_no_code_done()
 {
    // Verify netlink-proto 1.0.0-rc4 forwards zero-sized NLMSG_DONE (code:
    // None) when forward_done is enabled, and receipt exposes code == None.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            let flags = if seq == 2 {
                NLM_F_MULTIPART
            } else {
                NLM_F_MULTIPART | NLM_F_DUMP_INTR
            };
            incoming.push_back(Ok((
                encode_done(seq, TEST_CLIENT_PORT, flags, DoneMessage::empty()),
                SocketAddr::new(0, 0),
            )));
        });

    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let receipt = handle
        .request_dump_receipt(req.clone(), Nl80211ReceiptOptions::new())
        .await
        .expect("no-code DONE should be forwarded and accepted");

    assert!(receipt.is_no_code_done());
    assert!(!receipt.is_zero_code_done());
    assert_eq!(receipt.done.code, None);
    assert_eq!(receipt.messages.len(), 1);

    // Same no-code DONE with NLM_F_DUMP_INTR set must still be rejected.
    let err = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect_err("interrupted no-code DONE must be rejected");
    assert!(matches!(
        err,
        Nl80211ReceiptError::DumpInterrupted {
            message_index: 1,
            ..
        }
    ));

    task.abort();
}

#[tokio::test]
async fn dump_receipt_rejects_dump_intr_on_any_part_or_done() {
    for (intr_at_part, expected_index) in [(0usize, 0usize), (1, 1), (2, 2)] {
        let (task, handle, _unsolicited, _control) =
            spawn_scripted_connection(true, move |req, incoming| {
                let seq = req.header.sequence_number;
                let part0_flags = if intr_at_part == 0 {
                    NLM_F_MULTIPART | NLM_F_DUMP_INTR
                } else {
                    NLM_F_MULTIPART
                };
                let part1_flags = if intr_at_part == 1 {
                    NLM_F_MULTIPART | NLM_F_DUMP_INTR
                } else {
                    NLM_F_MULTIPART
                };
                let done_flags = if intr_at_part == 2 {
                    NLM_F_MULTIPART | NLM_F_DUMP_INTR
                } else {
                    NLM_F_MULTIPART
                };
                incoming.push_back(Ok((
                    encode_nl80211_reply(
                        seq,
                        TEST_CLIENT_PORT,
                        part0_flags,
                        sample_nmi_message(),
                    ),
                    SocketAddr::new(0, 0),
                )));
                incoming.push_back(Ok((
                    encode_nl80211_reply(
                        seq,
                        TEST_CLIENT_PORT,
                        part1_flags,
                        sample_ndi_message(),
                    ),
                    SocketAddr::new(0, 0),
                )));
                incoming.push_back(Ok((
                    encode_done(
                        seq,
                        TEST_CLIENT_PORT,
                        done_flags,
                        DoneMessage::new(0),
                    ),
                    SocketAddr::new(0, 0),
                )));
            });

        let req = handle.interface().get(Vec::new()).to_netlink_message();
        let err = handle
            .request_dump_receipt(req, Nl80211ReceiptOptions::new())
            .await
            .expect_err("NLM_F_DUMP_INTR must fail dump receipt");
        assert!(
            matches!(
                err,
                Nl80211ReceiptError::DumpInterrupted {
                    message_index,
                    ..
                } if message_index == expected_index
            ),
            "unexpected error for intr_at_part={intr_at_part}: {err:?}"
        );

        task.abort();
    }
}

#[tokio::test]
async fn dump_receipt_rejects_nonzero_done() {
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::with_extended_ack(
                        -EBUSY,
                        vec![ExtendedAckAttribute::Msg(
                            "dump aborted".to_string(),
                        )],
                    ),
                ),
                SocketAddr::new(0, 0),
            )));
        });

    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let err = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect_err("nonzero DONE must be rejected");
    match err {
        Nl80211ReceiptError::NonZeroDone { done, .. } => {
            assert_eq!(done.code, Some(-EBUSY));
            assert_eq!(done.extended_ack_message(), Some("dump aborted"));
        }
        other => panic!("expected NonZeroDone, got {other:?}"),
    }

    task.abort();
}

#[tokio::test]
async fn dump_receipt_rejects_inner_decode_error() {
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_malformed_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
        });

    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let err = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect_err("decode failure must reject dump receipt");
    match err {
        Nl80211ReceiptError::Transport(inner) => {
            assert_eq!(inner.kind(), ErrorKind::DecodeError);
        }
        other => panic!("expected Transport(DecodeError), got {other:?}"),
    }

    task.abort();
}

#[tokio::test]
async fn dump_receipt_rejects_matched_wire_overrun() {
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_overrun(seq, TEST_CLIENT_PORT),
                SocketAddr::new(0, 0),
            )));
        });

    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let err = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect_err("matched overrun must reject dump receipt");
    match err {
        Nl80211ReceiptError::Overrun { header } => {
            assert_eq!(header.sequence_number, 2);
        }
        other => panic!("expected Overrun, got {other:?}"),
    }

    task.abort();
}

#[tokio::test]
async fn supervised_dump_receipt_rejects_unsolicited_enobufs_loss() {
    // Subcase 1: ENOBUFS arrives asynchronously mid-dump and DONE is lost.
    let (task, handle, mut unsolicited, control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
        });

    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let stream = handle.request(req).await.unwrap();
    let push_control = control.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        // netlink-proto synthesizes seq=0 NLMSG_OVERRUN on unsolicited.
        push_control.push_incoming(Err(io::Error::from_raw_os_error(ENOBUFS)));
    });
    let err = collect_dump_receipt_supervised(
        stream,
        &mut unsolicited,
        Nl80211ReceiptOptions::new(),
        tokio::time::sleep(Duration::from_secs(5)),
    )
    .await
    .expect_err("unsolicited ENOBUFS must fail supervised dump receipt");
    match err {
        Nl80211ReceiptError::UnsolicitedOverrun { header, source } => {
            assert_eq!(header.sequence_number, 0);
            assert_eq!(source, SocketAddr::new(0, 0));
        }
        other => panic!("expected UnsolicitedOverrun, got {other:?}"),
    }
    task.abort();

    // Subcase 2: ENOBUFS happens in the same batch right alongside DONE (a
    // middle chunk was lost, yet DONE still arrived). Supervised collection
    // must still reject the dump rather than certifying it complete.
    let (task, handle, mut unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Err(io::Error::from_raw_os_error(ENOBUFS)));
        });

    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let stream = handle.request(req).await.unwrap();
    let err = collect_dump_receipt_supervised(
        stream,
        &mut unsolicited,
        Nl80211ReceiptOptions::new(),
        tokio::time::sleep(Duration::from_secs(5)),
    )
    .await
    .expect_err("ENOBUFS alongside DONE must still fail supervised receipt");
    assert!(matches!(
        err,
        Nl80211ReceiptError::UnsolicitedOverrun { .. }
    ));
    task.abort();
}

#[tokio::test]
async fn wrong_sequence_and_wrong_source_are_routed_unsolicited_and_drained() {
    let (task, handle, mut unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            // Wrong sequence number from kernel -> routed to unsolicited.
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq + 99,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_ndi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            // Matching sequence number from non-kernel port -> routed to
            // unsolicited.
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_ndi_message(),
                ),
                SocketAddr::new(9999, 0),
            )));
            // Legitimate reply + DONE from kernel port 0.
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
        });

    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let stream = handle.request(req).await.unwrap();
    let receipt = collect_dump_receipt_supervised(
        stream,
        &mut unsolicited,
        Nl80211ReceiptOptions::new(),
        tokio::time::sleep(Duration::from_secs(5)),
    )
    .await
    .expect("legitimate dump should succeed while draining stray frames");

    assert_eq!(receipt.messages.len(), 1);
    assert_eq!(receipt.into_inner_messages(), vec![sample_nmi_message()]);
    // Both unmatched frames were drained from the unsolicited queue.
    assert!(unsolicited.next().now_or_never().is_none());

    task.abort();
}

#[tokio::test]
async fn direct_stream_rejects_zero_seq_mismatched_seq_and_mismatched_port() {
    // Sequence 0 (reserved for unsolicited kernel traffic) is always rejected.
    let zero_seq_stream = stream::iter([Ok(nl80211_envelope(
        0,
        TEST_CLIENT_PORT,
        NLM_F_MULTIPART,
        sample_nmi_message(),
    ))]);
    let err =
        collect_dump_receipt(zero_seq_stream, Nl80211ReceiptOptions::new())
            .await
            .unwrap_err();
    assert!(matches!(
        err,
        Nl80211ReceiptError::ScopeMismatch {
            actual_sequence: 0,
            ..
        }
    ));

    // Mismatched sequence number on DONE.
    let mut bad_done_hdr = NetlinkHeader::default();
    bad_done_hdr.sequence_number = 8;
    bad_done_hdr.port_number = TEST_CLIENT_PORT;
    let mismatch_seq_stream = stream::iter([
        Ok(nl80211_envelope(
            7,
            TEST_CLIENT_PORT,
            NLM_F_MULTIPART,
            sample_nmi_message(),
        )),
        Ok(NetlinkMessage::new(
            bad_done_hdr,
            NetlinkPayload::Done(DoneMessage::new(0)),
        )),
    ]);
    let err =
        collect_dump_receipt(mismatch_seq_stream, Nl80211ReceiptOptions::new())
            .await
            .unwrap_err();
    assert!(matches!(
        err,
        Nl80211ReceiptError::ScopeMismatch {
            expected_sequence: Some(7),
            actual_sequence: 8,
            ..
        }
    ));

    // Mismatched port number on second envelope.
    let mismatch_port_stream = stream::iter([
        Ok(nl80211_envelope(
            7,
            TEST_CLIENT_PORT,
            NLM_F_MULTIPART,
            sample_nmi_message(),
        )),
        Ok(nl80211_envelope(
            7,
            TEST_CLIENT_PORT + 1,
            NLM_F_MULTIPART,
            sample_ndi_message(),
        )),
    ]);
    let err = collect_dump_receipt(
        mismatch_port_stream,
        Nl80211ReceiptOptions::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        Nl80211ReceiptError::ScopeMismatch {
            expected_port: Some(TEST_CLIENT_PORT),
            actual_port,
            ..
        } if actual_port == TEST_CLIENT_PORT + 1
    ));

    // Explicit options.with_expected_sequence mismatch.
    let wrong_expected = stream::iter([Ok(nl80211_envelope(
        7,
        TEST_CLIENT_PORT,
        NLM_F_MULTIPART,
        sample_nmi_message(),
    ))]);
    let err = collect_dump_receipt(
        wrong_expected,
        Nl80211ReceiptOptions::new().with_expected_sequence(99),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        Nl80211ReceiptError::ScopeMismatch {
            expected_sequence: Some(99),
            actual_sequence: 7,
            ..
        }
    ));
}

#[tokio::test]
async fn dump_receipt_rejects_silent_eof_driver_exit_timeout_and_limit() {
    // 1. Silent EOF when forward_done is NOT enabled on the connection.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(false, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
        });
    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let err = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect_err("suppressed DONE / silent EOF must fail dump receipt");
    assert!(matches!(err, Nl80211ReceiptError::UnexpectedEof));
    task.abort();

    // 2. Driver task exit / abort mid-dump surfaces ConnectionClosed.
    let (task, handle, _unsolicited, control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            // Intentionally omit DONE so dump stays open when task aborts.
        });
    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let stream = handle.request(req).await.unwrap();
    // Wait until the dump request has been sent, then abort the driver task.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(control.outgoing_messages().len(), 2);
    task.abort();
    let _ = task.await;
    let err = collect_dump_receipt(stream, Nl80211ReceiptOptions::new())
        .await
        .expect_err("aborted connection task must fail dump receipt");
    match err {
        Nl80211ReceiptError::Transport(inner) => {
            assert_eq!(inner.kind(), ErrorKind::RequestFailed);
        }
        other => panic!("expected Transport(RequestFailed), got {other:?}"),
    }

    // 3. Bounded waiting / timeout when kernel never sends DONE.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
        });
    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let stream = handle.request(req).await.unwrap();
    let err = collect_dump_receipt_until(
        stream,
        Nl80211ReceiptOptions::new(),
        tokio::time::sleep(Duration::from_millis(25)),
    )
    .await
    .expect_err("stalled dump must time out");
    assert!(matches!(err, Nl80211ReceiptError::TimedOut));
    task.abort();

    // 4. Bounded message limit (max_messages).
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_ndi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
        });
    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let err = handle
        .request_dump_receipt(
            req,
            Nl80211ReceiptOptions::new().with_max_messages(1),
        )
        .await
        .expect_err("exceeding max_messages must fail");
    assert!(matches!(
        err,
        Nl80211ReceiptError::LimitExceeded { max_messages: 1 }
    ));
    task.abort();
}

#[tokio::test]
async fn ack_receipt_distinguishes_zero_ack_nack_and_silent_close() {
    // 1. Explicit zero-code ACK for DEL_INTERFACE, plus reply+ACK for
    // NEW_INTERFACE, plus NACK with redacted original_request.
    let (task, handle, mut unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            assert_eq!(
                req.header.flags & (NLM_F_REQUEST | NLM_F_ACK),
                NLM_F_REQUEST | NLM_F_ACK
            );
            let NetlinkPayload::InnerMessage(raw) = &req.payload else {
                panic!("expected InnerMessage");
            };
            let parsed =
                raw.parse_into_genlmsg::<Nl80211Message>().unwrap().payload;
            match parsed.cmd {
                Nl80211Command::DelInterface => {
                    incoming.push_back(Ok((
                        encode_error(
                            seq,
                            TEST_CLIENT_PORT,
                            0,
                            ErrorMessage::new(0, Vec::new(), Vec::new()),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                }
                Nl80211Command::NewInterface => {
                    // Solicited reply followed by explicit zero-code ACK.
                    incoming.push_back(Ok((
                        encode_nl80211_reply(
                            seq,
                            TEST_CLIENT_PORT,
                            0,
                            sample_nmi_message(),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                    incoming.push_back(Ok((
                        encode_error(
                            seq,
                            TEST_CLIENT_PORT,
                            0,
                            ErrorMessage::new(0, Vec::new(), Vec::new()),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                }
                Nl80211Command::SetInterface => {
                    // Nonzero NACK with echoed request bytes that must be
                    // cleared in Nl80211ReceiptError::NetlinkError.
                    incoming.push_back(Ok((
                        encode_error(
                            seq,
                            TEST_CLIENT_PORT,
                            0,
                            ErrorMessage::new(
                                -EBUSY,
                                vec![0xaa; 32],
                                Vec::new(),
                            ),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                }
                Nl80211Command::StopNan => {
                    // Stalled command followed by ENOBUFS overrun.
                    incoming
                        .push_back(Err(io::Error::from_raw_os_error(ENOBUFS)));
                }
                other => panic!("unexpected cmd {other:?}"),
            }
        });

    let del_msg =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::DelInterface,
            vec![Nl80211Attr::IfIndex(7)],
        )));
    let del_receipt = handle
        .request_ack_receipt(del_msg, Nl80211ReceiptOptions::new())
        .await
        .expect("explicit zero-code ACK should succeed");
    assert_eq!(del_receipt.ack.code, 0);
    assert!(del_receipt.messages.is_empty());
    assert_eq!(del_receipt.scope.port_number, TEST_CLIENT_PORT);

    let new_msg =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::NewInterface,
            vec![
                Nl80211Attr::Wiphy(0),
                Nl80211Attr::Iftype(Nl80211Iftype::Nan),
            ],
        )));
    let new_receipt = handle
        .request_ack_receipt(new_msg, Nl80211ReceiptOptions::new())
        .await
        .expect("reply + explicit zero-code ACK should succeed");
    assert_eq!(new_receipt.ack.code, 0);
    assert_eq!(
        new_receipt.into_inner_messages(),
        vec![sample_nmi_message()]
    );

    let set_msg =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::SetInterface,
            vec![Nl80211Attr::IfIndex(7)],
        )));
    let err = handle
        .request_ack_receipt(set_msg, Nl80211ReceiptOptions::new())
        .await
        .expect_err("nonzero NACK must fail ACK receipt");
    match err {
        Nl80211ReceiptError::NetlinkError { error, .. } => {
            assert_eq!(error.code, -EBUSY);
            assert!(
                error.original_request.is_empty(),
                "original_request must be cleared for redaction"
            );
        }
        other => panic!("expected NetlinkError, got {other:?}"),
    }

    // Unsolicited ENOBUFS during supervised ACK wait.
    let mut stop_msg =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::StopNan,
            vec![Nl80211Attr::Wdev(0x1_0000_0001)],
        )));
    stop_msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    let stop_stream = handle.request(stop_msg).await.unwrap();
    let err = collect_ack_receipt_supervised(
        stop_stream,
        &mut unsolicited,
        Nl80211ReceiptOptions::new(),
        tokio::time::sleep(Duration::from_secs(5)),
    )
    .await
    .expect_err("unsolicited ENOBUFS must fail supervised ACK receipt");
    assert!(matches!(
        err,
        Nl80211ReceiptError::UnsolicitedOverrun { .. }
    ));
    task.abort();

    // 2. Silent close when forward_ack is NOT enabled on the connection.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(false, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_error(
                    seq,
                    TEST_CLIENT_PORT,
                    0,
                    ErrorMessage::new(0, Vec::new(), Vec::new()),
                ),
                SocketAddr::new(0, 0),
            )));
        });
    let del_msg =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::DelInterface,
            vec![Nl80211Attr::IfIndex(7)],
        )));
    let err = handle
        .request_ack_receipt(del_msg, Nl80211ReceiptOptions::new())
        .await
        .expect_err("suppressed ACK / silent close must fail ACK receipt");
    assert!(matches!(err, Nl80211ReceiptError::UnexpectedEof));
    task.abort();

    // 3. Direct stream silent close after a reply (without ACK) and timeout.
    let no_ack_stream = stream::iter([Ok(nl80211_envelope(
        5,
        TEST_CLIENT_PORT,
        0,
        sample_nmi_message(),
    ))]);
    let err = collect_ack_receipt(no_ack_stream, Nl80211ReceiptOptions::new())
        .await
        .unwrap_err();
    assert!(matches!(err, Nl80211ReceiptError::UnexpectedEof));

    let pending_stream = stream::pending::<
        Result<
            NetlinkMessage<netlink_packet_generic::GenlMessage<Nl80211Message>>,
            Nl80211Error,
        >,
    >();
    let err = collect_ack_receipt_until(
        pending_stream,
        Nl80211ReceiptOptions::new(),
        tokio::time::sleep(Duration::from_millis(15)),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Nl80211ReceiptError::TimedOut));
}

#[tokio::test]
async fn wiphy_coalescing_alone_does_not_certify_completion() {
    let responder =
        |req: NetlinkMessage<RawGenlMessage>,
         incoming: &mut VecDeque<io::Result<(Vec<u8>, SocketAddr)>>| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_wiphy_chunk_1(),
                ),
                SocketAddr::new(0, 0),
            )));
            // Mark the second chunk with NLM_F_DUMP_INTR (concurrent kernel
            // generation change during split dump).
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART | NLM_F_DUMP_INTR,
                    sample_wiphy_chunk_2(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
        };

    // High-level execute_parsed() strips outer headers and coalesces anyway.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(false, responder);
    let parsed = handle
        .wiphy()
        .get()
        .execute_parsed()
        .await
        .expect("execute_parsed does not check NLM_F_DUMP_INTR");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].wiphy_name.as_deref(), Some("phy0"));
    task.abort();

    // Pure coalescing also succeeds on an arbitrary truncated prefix.
    let truncated =
        Nl80211WiphyParsed::coalesce_messages(vec![sample_wiphy_chunk_1()]);
    assert_eq!(truncated.len(), 1);
    assert!(truncated[0].supported_iftypes.is_empty());

    // Certified dump receipt rejects the exact same interrupted split dump.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, responder);
    let req = handle.wiphy().get().to_netlink_message();
    let err = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect_err("dump receipt must reject interrupted split wiphy dump");
    assert!(matches!(
        err,
        Nl80211ReceiptError::DumpInterrupted {
            message_index: 1,
            ..
        }
    ));
    task.abort();
}

#[tokio::test]
async fn existing_adapters_stay_compatible_and_require_unforwarded_connection()
{
    let responder =
        |req: NetlinkMessage<RawGenlMessage>,
         incoming: &mut VecDeque<io::Result<(Vec<u8>, SocketAddr)>>| {
            let seq = req.header.sequence_number;
            let NetlinkPayload::InnerMessage(raw) = &req.payload else {
                panic!("expected InnerMessage");
            };
            let parsed =
                raw.parse_into_genlmsg::<Nl80211Message>().unwrap().payload;
            match parsed.cmd {
                Nl80211Command::GetInterface => {
                    incoming.push_back(Ok((
                        encode_nl80211_reply(
                            seq,
                            TEST_CLIENT_PORT,
                            NLM_F_MULTIPART,
                            sample_nmi_message(),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                    incoming.push_back(Ok((
                        encode_done(
                            seq,
                            TEST_CLIENT_PORT,
                            NLM_F_MULTIPART,
                            DoneMessage::new(0),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                }
                Nl80211Command::GetWiphy => {
                    incoming.push_back(Ok((
                        encode_nl80211_reply(
                            seq,
                            TEST_CLIENT_PORT,
                            NLM_F_MULTIPART,
                            sample_wiphy_chunk_1(),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                    incoming.push_back(Ok((
                        encode_nl80211_reply(
                            seq,
                            TEST_CLIENT_PORT,
                            NLM_F_MULTIPART,
                            sample_wiphy_chunk_2(),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                    incoming.push_back(Ok((
                        encode_done(
                            seq,
                            TEST_CLIENT_PORT,
                            NLM_F_MULTIPART,
                            DoneMessage::new(0),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                }
                Nl80211Command::DelInterface => {
                    incoming.push_back(Ok((
                        encode_error(
                            seq,
                            TEST_CLIENT_PORT,
                            0,
                            ErrorMessage::new(0, Vec::new(), Vec::new()),
                        ),
                        SocketAddr::new(0, 0),
                    )));
                }
                other => panic!("unexpected cmd {other:?}"),
            }
        };

    // On a default connection (forward_done=false, forward_ack=false), all
    // existing high-level adapters keep their exact behavior.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(false, responder);

    let mut ifaces = handle.interface().get(Vec::new()).execute().await;
    let mut rows = Vec::new();
    while let Some(msg) = ifaces.try_next().await.unwrap() {
        rows.push(msg.payload);
    }
    assert_eq!(rows, vec![sample_nmi_message()]);

    let wiphys = handle.wiphy().get().execute_parsed().await.unwrap();
    assert_eq!(wiphys.len(), 1);
    assert_eq!(wiphys[0].wiphy_name.as_deref(), Some("phy0"));

    handle
        .interface()
        .delete(vec![Nl80211Attr::IfIndex(7)])
        .execute()
        .await
        .unwrap();
    task.abort();

    // Documented hazard proof: enabling receipt forwarding on a connection
    // shared with existing execute()/execute_ack() helpers causes try_nl80211!
    // to reject forwarded DONE as UnexpectedMessage and zero ACK as
    // NetlinkError.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, responder);

    let mut ifaces = handle.interface().get(Vec::new()).execute().await;
    let first = ifaces.try_next().await.unwrap().unwrap();
    assert_eq!(first.payload, sample_nmi_message());
    let done_err = ifaces.try_next().await.unwrap_err();
    assert!(matches!(done_err, Nl80211Error::UnexpectedMessage(_)));

    let ack_err = handle
        .interface()
        .delete(vec![Nl80211Attr::IfIndex(7)])
        .execute()
        .await
        .unwrap_err();
    assert!(matches!(
        ack_err,
        Nl80211Error::NetlinkError { error, .. } if error.code == 0
    ));
    task.abort();
}

#[test]
fn receipt_error_display_and_sources() {
    let mut err = ErrorMessage::default();
    err.code = -EPERM;
    let nl_err = Nl80211ReceiptError::NetlinkError {
        header: NetlinkHeader::default(),
        error: err,
    };
    assert!(std::error::Error::source(&nl_err).is_some());
    assert!(nl_err.to_string().contains("netlink error"));

    let transport = Nl80211ReceiptError::from(Nl80211Error::RequestFailed(
        "closed".to_string(),
    ));
    assert!(std::error::Error::source(&transport).is_some());
    assert!(transport.to_string().contains("closed"));

    let eof = Nl80211ReceiptError::UnexpectedEof;
    assert!(std::error::Error::source(&eof).is_none());
    assert!(eof.to_string().contains("enable_receipt_forwarding"));

    let opts = Nl80211ReceiptOptions::new()
        .with_expected_sequence(11)
        .with_expected_port(22)
        .with_max_messages(33);
    assert_eq!(opts.expected_sequence(), Some(11));
    assert_eq!(opts.expected_port(), Some(22));
    assert_eq!(opts.max_messages(), Some(33));

    // Confirm raw request stream + Pin compatibility compiles cleanly.
    let _check_pin: fn(Pin<Box<dyn futures_core::Stream<Item = ()>>>) -> usize =
        |_| 0;
}

#[tokio::test]
async fn empty_dump_and_unexpected_control_payloads_and_socket_io_error() {
    // 1. Empty dump (0 data envelopes + matching DONE) certifies empty result
    // and captures scope from DONE.
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_done(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    DoneMessage::new(0),
                ),
                SocketAddr::new(0, 0),
            )));
        });
    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let receipt = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect("empty dump with explicit DONE should succeed");
    assert!(receipt.messages.is_empty());
    assert_eq!(receipt.scope.sequence_number, 2);
    assert!(receipt.is_zero_code_done());
    task.abort();

    // 2. Fatal socket I/O error mid-dump surfaces Transport(IoError).
    let (task, handle, _unsolicited, _control) =
        spawn_scripted_connection(true, |req, incoming| {
            let seq = req.header.sequence_number;
            incoming.push_back(Ok((
                encode_nl80211_reply(
                    seq,
                    TEST_CLIENT_PORT,
                    NLM_F_MULTIPART,
                    sample_nmi_message(),
                ),
                SocketAddr::new(0, 0),
            )));
            incoming.push_back(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "simulated socket reset",
            )));
        });
    let req = handle.interface().get(Vec::new()).to_netlink_message();
    let err = handle
        .request_dump_receipt(req, Nl80211ReceiptOptions::new())
        .await
        .expect_err("socket I/O error must reject dump receipt");
    match err {
        Nl80211ReceiptError::Transport(inner) => {
            assert_eq!(inner.kind(), ErrorKind::IoError);
        }
        other => panic!("expected Transport(IoError), got {other:?}"),
    }
    let _ = task.await;

    // 3. Unexpected control payloads (Noop/zero-ACK on dump, Done/Noop/Overrun
    // on ACK stream).
    let mut hdr = NetlinkHeader::default();
    hdr.sequence_number = 5;
    hdr.port_number = TEST_CLIENT_PORT;

    let err = collect_dump_receipt(
        stream::iter([Ok(NetlinkMessage::new(hdr, NetlinkPayload::Noop))]),
        Nl80211ReceiptOptions::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Nl80211ReceiptError::UnexpectedPayload { .. }));

    let err = collect_dump_receipt(
        stream::iter([Ok(NetlinkMessage::new(
            hdr,
            NetlinkPayload::Error(ErrorMessage::new(0, Vec::new(), Vec::new())),
        ))]),
        Nl80211ReceiptOptions::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Nl80211ReceiptError::UnexpectedPayload { .. }));

    let err = collect_ack_receipt(
        stream::iter([Ok(NetlinkMessage::new(
            hdr,
            NetlinkPayload::Done(DoneMessage::new(0)),
        ))]),
        Nl80211ReceiptOptions::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Nl80211ReceiptError::UnexpectedPayload { .. }));

    let err = collect_ack_receipt(
        stream::iter([Ok(NetlinkMessage::new(
            hdr,
            NetlinkPayload::Overrun(vec![1, 2, 3]),
        ))]),
        Nl80211ReceiptOptions::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Nl80211ReceiptError::Overrun { .. }));
}
