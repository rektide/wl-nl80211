// SPDX-License-Identifier: MIT

//! Opt-in dump-completion and command-acknowledgement receipt collectors.
//!
//! High-level `wl-nl80211` helpers such as
//! [`Nl80211InterfaceGetRequest::execute`](crate::Nl80211InterfaceGetRequest::execute),
//! [`Nl80211WiphyGetRequest::execute_parsed`](crate::Nl80211WiphyGetRequest::execute_parsed),
//! and [`Nl80211InterfaceDeleteRequest::execute`](crate::Nl80211InterfaceDeleteRequest::execute)
//! strip outer [`NetlinkHeader`] flags and rely on `netlink-proto`'s default
//! suppression of successful `NLMSG_DONE` and zero-code `NLMSG_ERROR` (`ACK`)
//! messages. That makes a legitimately finished dump indistinguishable from
//! silent stream EOF or an `NLM_F_DUMP_INTR`-flagged dump, and makes an
//! explicit kernel `ACK` indistinguishable from a closed stream.
//!
//! This module provides opt-in, runtime-agnostic receipt collectors built on
//! top of [`Nl80211Handle::request`](crate::Nl80211Handle::request) and
//! `netlink-proto 1.0.0-rc4`.
//!
//! # Dedicated connection requirement
//!
//! Call [`enable_receipt_forwarding`] (which enables
//! [`Connection::set_forward_done`] and [`Connection::set_forward_ack`]) on a
//! **dedicated** connection before spawning it. Do **not** enable those flags
//! on a connection shared with ordinary `execute()` / `execute_ack()` helpers:
//! those helpers map any forwarded `NLMSG_DONE` to
//! [`Nl80211Error::UnexpectedMessage`] and any forwarded `NLMSG_ERROR`
//! (including code `0`) to [`Nl80211Error::NetlinkError`].
//!
//! # `NLMSG_DONE` codes on `netlink-proto 1.0.0-rc4`
//!
//! `netlink-proto 1.0.0-rc4` treats both a 4-byte zero code
//! (`DoneMessage { code: Some(0), .. }`, the normal Linux `nl80211` wire form)
//! and a zero-sized `NLMSG_DONE` without a code field
//! (`DoneMessage { code: None, .. }`) as successful dump completion when
//! `forward_done` is enabled, while always forwarding nonzero `DONE` codes.
//! [`collect_dump_receipt`] preserves [`Nl80211DumpReceipt::done`] so callers
//! can inspect [`DoneMessage::code`] directly (for example via
//! [`Nl80211DumpReceipt::is_zero_code_done`] or
//! [`Nl80211DumpReceipt::is_no_code_done`]).
//!
//! # Matched vs. unsolicited loss, bounded waiting, and queue limits
//!
//! - A wire `NLMSG_OVERRUN` whose sequence number matches an in-flight request
//!   is forwarded onto that request's response stream and rejected with
//!   [`Nl80211ReceiptError::Overrun`].
//! - A socket receive-buffer overflow (`ENOBUFS`) is synthesized by
//!   `netlink-proto` with `sequence_number == 0`, so it is delivered on
//!   [`NetlinkUnsolicitedStream`](crate::proto::NetlinkUnsolicitedStream)
//!   rather than failing in-flight request streams directly. Use
//!   [`collect_dump_receipt_supervised`] or [`collect_ack_receipt_supervised`]
//!   to drain the unsolicited stream concurrently and reject unsolicited
//!   overruns with [`Nl80211ReceiptError::UnsolicitedOverrun`].
//! - Use [`collect_dump_receipt_until`], [`collect_ack_receipt_until`], or the
//!   `*_supervised` variants together with
//!   [`Nl80211ReceiptOptions::with_max_messages`] to enforce bounded waiting
//!   and bounded collection. Dropping the response stream on timeout or limit
//!   exceeded cancels pending request tracking in `netlink-proto`; late replies
//!   then arrive on the unsolicited stream and should be drained.
//! - **Residual `netlink-proto 1.0.0-rc4` limits:** `netlink-proto`'s internal
//!   channels (`requests`, `cancellations`, `unsolicited`, and per-request
//!   response queues) and `Protocol` queues remain unbounded, and
//!   `NetlinkCodec::decode` discards truncated/malformed outer netlink headers
//!   rather than emitting a stream error (whereas inner `Nl80211Message` decode
//!   failures surface as [`Nl80211Error::DecodeFailed`]).
//! - Coalescing split wiphy chunks alone
//!   ([`Nl80211WiphyParsed::coalesce_messages`](crate::Nl80211WiphyParsed::coalesce_messages)
//!   / [`Nl80211WiphyGetRequest::execute_parsed`](crate::Nl80211WiphyGetRequest::execute_parsed))
//!   never certifies dump completion. Collect an [`Nl80211DumpReceipt`] first,
//!   then coalesce `receipt.into_inner_messages()`.
//!
//! # Example
//!
//! ```no_run
//! # #[cfg(feature = "tokio_socket")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use std::time::Duration;
//! use wl_nl80211::{
//!     Nl80211ReceiptOptions, Nl80211WiphyParsed,
//!     collect_dump_receipt_supervised, enable_receipt_forwarding,
//!     new_connection,
//! };
//!
//! let (mut conn, handle, mut unsolicited) = new_connection()?;
//! enable_receipt_forwarding(&mut conn);
//! tokio::spawn(conn);
//!
//! let req = handle.wiphy().get().to_netlink_message();
//! let stream = handle.request(req).await?;
//! let receipt = collect_dump_receipt_supervised(
//!     stream,
//!     &mut unsolicited,
//!     Nl80211ReceiptOptions::new().with_max_messages(128),
//!     tokio::time::sleep(Duration::from_secs(5)),
//! )
//! .await?;
//! let scope = receipt.scope;
//! let wiphys =
//!     Nl80211WiphyParsed::coalesce_messages(receipt.into_inner_messages());
//! let _ = (scope, wiphys);
//! # Ok(())
//! # }
//! ```

use std::fmt::{self, Display};
use std::future::Future;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};

use futures_core::Stream;
use futures_util::StreamExt;
use futures_util::future::{Either, poll_fn, select};
use genetlink::{GenetlinkError, RawGenlMessage};
use netlink_packet_core::{
    DoneMessage, ErrorMessage, NLM_F_DUMP_INTR, NetlinkHeader, NetlinkMessage,
    NetlinkPayload,
};
use netlink_packet_generic::GenlMessage;
use netlink_proto::{
    Connection, NetlinkMessageCodec, NetlinkProtoError,
    sys::{AsyncSocket, SocketAddr},
};

use crate::{Nl80211Error, Nl80211Message};

const MAX_ITEMS_PER_POLL: usize = 64;
const MAX_FINAL_UNSOLICITED_DRAIN: usize = 4096;

/// Netlink header scope verified across a solicited response stream.
///
/// Every envelope in a single solicited dump or ACK stream must carry a
/// nonzero [`sequence_number`](Self::sequence_number) and a consistent
/// [`port_number`](Self::port_number).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nl80211RequestScope {
    /// Netlink sequence number (`nlmsg_seq`), guaranteed nonzero.
    pub sequence_number: u32,
    /// Netlink port ID (`nlmsg_pid`) carried in the response headers.
    pub port_number: u32,
}

/// Validation options and collection bounds for dump and ACK receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Nl80211ReceiptOptions {
    expected_sequence: Option<u32>,
    expected_port: Option<u32>,
    max_messages: Option<usize>,
}

impl Nl80211ReceiptOptions {
    /// Create default receipt options with no fixed scope expectations or
    /// message-count limit.
    pub fn new() -> Self {
        Self::default()
    }

    /// Require every envelope (including the terminating `DONE` or `ACK`) to
    /// carry this exact `NetlinkHeader::sequence_number`.
    pub fn with_expected_sequence(mut self, sequence_number: u32) -> Self {
        self.expected_sequence = Some(sequence_number);
        self
    }

    /// Require every envelope (including the terminating `DONE` or `ACK`) to
    /// carry this exact `NetlinkHeader::port_number`.
    pub fn with_expected_port(mut self, port_number: u32) -> Self {
        self.expected_port = Some(port_number);
        self
    }

    /// Bound the number of `InnerMessage` envelopes retained before returning
    /// [`Nl80211ReceiptError::LimitExceeded`].
    ///
    /// This bounds the collector's own buffer and stops polling the stream
    /// (which cancels pending request tracking in `netlink-proto` when the
    /// stream is dropped), but does not bound `netlink-proto`'s internal
    /// channels.
    pub fn with_max_messages(mut self, max_messages: usize) -> Self {
        self.max_messages = Some(max_messages);
        self
    }

    /// Expected sequence number constraint, if set.
    pub fn expected_sequence(&self) -> Option<u32> {
        self.expected_sequence
    }

    /// Expected port number constraint, if set.
    pub fn expected_port(&self) -> Option<u32> {
        self.expected_port
    }

    /// Configured maximum number of `InnerMessage` envelopes, if set.
    pub fn max_messages(&self) -> Option<usize> {
        self.max_messages
    }
}

/// Certified outcome of a multipart nl80211 dump stream.
///
/// Preserves the ordered raw [`NetlinkMessage`] envelopes, the verified
/// [`Nl80211RequestScope`], and the explicit terminating `NLMSG_DONE` header
/// and [`DoneMessage`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Nl80211DumpReceipt {
    /// Request scope verified across all envelopes and `NLMSG_DONE`.
    pub scope: Nl80211RequestScope,
    /// Ordered raw response envelopes received before `NLMSG_DONE`.
    pub messages: Vec<NetlinkMessage<GenlMessage<Nl80211Message>>>,
    /// Outer netlink header of the terminating `NLMSG_DONE` message.
    pub done_header: NetlinkHeader,
    /// Terminating `NLMSG_DONE` payload (`code` is `Some(0)` or `None`).
    pub done: DoneMessage,
}

impl Nl80211DumpReceipt {
    /// Return `true` when `NLMSG_DONE` carried an explicit 4-byte zero code
    /// (`Some(0)`).
    pub fn is_zero_code_done(&self) -> bool {
        self.done.code == Some(0)
    }

    /// Return `true` when `NLMSG_DONE` was a zero-sized message with no code
    /// field (`None`).
    pub fn is_no_code_done(&self) -> bool {
        self.done.code.is_none()
    }

    /// Iterate over the inner [`Nl80211Message`] payloads in arrival order.
    pub fn inner_messages(&self) -> impl Iterator<Item = &Nl80211Message> {
        self.messages.iter().filter_map(|msg| match &msg.payload {
            NetlinkPayload::InnerMessage(genl) => Some(&genl.payload),
            _ => None,
        })
    }

    /// Consume the receipt and return the inner [`Nl80211Message`] payloads in
    /// arrival order.
    pub fn into_inner_messages(self) -> Vec<Nl80211Message> {
        self.messages
            .into_iter()
            .filter_map(|msg| match msg.payload {
                NetlinkPayload::InnerMessage(genl) => Some(genl.payload),
                _ => None,
            })
            .collect()
    }
}

/// Certified outcome of an acknowledged (`NLM_F_ACK`) nl80211 command.
///
/// Requires an explicit matching zero-code `NLMSG_ERROR` acknowledgement
/// (`error.code == 0`) while preserving any ordered response envelopes
/// received before the `ACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Nl80211AckReceipt {
    /// Request scope verified across all envelopes and the terminating `ACK`.
    pub scope: Nl80211RequestScope,
    /// Ordered raw response envelopes received before the `ACK` (empty for
    /// ACK-only commands).
    pub messages: Vec<NetlinkMessage<GenlMessage<Nl80211Message>>>,
    /// Outer netlink header of the terminating zero-code `NLMSG_ERROR`.
    pub ack_header: NetlinkHeader,
    /// Terminating zero-code `NLMSG_ERROR` payload (`code == 0`).
    pub ack: ErrorMessage,
}

impl Nl80211AckReceipt {
    /// Iterate over the inner [`Nl80211Message`] payloads received before the
    /// `ACK`, in arrival order.
    pub fn inner_messages(&self) -> impl Iterator<Item = &Nl80211Message> {
        self.messages.iter().filter_map(|msg| match &msg.payload {
            NetlinkPayload::InnerMessage(genl) => Some(&genl.payload),
            _ => None,
        })
    }

    /// Consume the receipt and return the inner [`Nl80211Message`] payloads
    /// received before the `ACK`, in arrival order.
    pub fn into_inner_messages(self) -> Vec<Nl80211Message> {
        self.messages
            .into_iter()
            .filter_map(|msg| match msg.payload {
                NetlinkPayload::InnerMessage(genl) => Some(genl.payload),
                _ => None,
            })
            .collect()
    }
}

/// Error returned when a dump or command acknowledgement receipt cannot be
/// certified.
#[derive(Debug)]
#[non_exhaustive]
pub enum Nl80211ReceiptError {
    /// `NLM_F_DUMP_INTR` was set on a dump envelope or on `NLMSG_DONE`.
    DumpInterrupted {
        header: NetlinkHeader,
        /// Zero-based index of the interrupted message (`messages.len()` when
        /// the flag appeared on `NLMSG_DONE`).
        message_index: usize,
    },
    /// `NLMSG_DONE` carried a nonzero error code.
    NonZeroDone {
        header: NetlinkHeader,
        done: DoneMessage,
    },
    /// The kernel returned a nonzero `NLMSG_ERROR` (`NACK`).
    ///
    /// `error.original_request` is cleared to match `wl-nl80211`'s error
    /// redaction behavior.
    NetlinkError {
        header: NetlinkHeader,
        error: ErrorMessage,
    },
    /// A matched `NLMSG_OVERRUN` arrived on the request response stream.
    Overrun { header: NetlinkHeader },
    /// An unsolicited `NLMSG_OVERRUN` (for example synthesized from socket
    /// `ENOBUFS`) was observed while supervising the unsolicited stream.
    UnsolicitedOverrun {
        header: NetlinkHeader,
        source: SocketAddr,
    },
    /// The response stream ended before an explicit matching `NLMSG_DONE` or
    /// zero-code `ACK` was received.
    UnexpectedEof,
    /// An envelope had sequence number `0` or violated the established or
    /// expected `(sequence_number, port_number)` request scope.
    ScopeMismatch {
        expected_sequence: Option<u32>,
        actual_sequence: u32,
        expected_port: Option<u32>,
        actual_port: u32,
    },
    /// An unexpected netlink control payload arrived on the response stream.
    UnexpectedPayload {
        header: NetlinkHeader,
        description: &'static str,
    },
    /// The response exceeded [`Nl80211ReceiptOptions::max_messages`].
    LimitExceeded { max_messages: usize },
    /// The caller-supplied deadline elapsed before receipt completion.
    TimedOut,
    /// The underlying request or connection stream yielded an error (such as a
    /// decode failure, socket I/O error, or driver task exit / closed
    /// connection).
    Transport(Nl80211Error),
}

impl Display for Nl80211ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DumpInterrupted {
                header,
                message_index,
            } => write!(
                f,
                "nl80211 dump interrupted (NLM_F_DUMP_INTR) at envelope \
                 {message_index} (seq={}, flags={:#x})",
                header.sequence_number, header.flags
            ),
            Self::NonZeroDone { header, done } => write!(
                f,
                "nl80211 dump finished with nonzero NLMSG_DONE code {:?} \
                 (seq={})",
                done.code, header.sequence_number
            ),
            Self::NetlinkError { header, error } => write!(
                f,
                "nl80211 request rejected with netlink error {} (seq={})",
                error, header.sequence_number
            ),
            Self::Overrun { header } => write!(
                f,
                "matched netlink overrun on request stream (seq={})",
                header.sequence_number
            ),
            Self::UnsolicitedOverrun { header, source } => write!(
                f,
                "unsolicited netlink overrun observed during request \
                 (seq={}, source={source:?})",
                header.sequence_number
            ),
            Self::UnexpectedEof => write!(
                f,
                "netlink response stream ended before explicit receipt \
                 (check enable_receipt_forwarding on a dedicated connection)"
            ),
            Self::ScopeMismatch {
                expected_sequence,
                actual_sequence,
                expected_port,
                actual_port,
            } => write!(
                f,
                "netlink response scope mismatch: expected \
                 (seq={expected_sequence:?}, port={expected_port:?}), got \
                 (seq={actual_sequence}, port={actual_port})"
            ),
            Self::UnexpectedPayload {
                header,
                description,
            } => write!(
                f,
                "unexpected netlink payload ({description}) on request stream \
                 (seq={}, type={})",
                header.sequence_number, header.message_type
            ),
            Self::LimitExceeded { max_messages } => write!(
                f,
                "nl80211 receipt exceeded configured max_messages limit \
                 ({max_messages})"
            ),
            Self::TimedOut => {
                write!(f, "timed out waiting for nl80211 receipt")
            }
            Self::Transport(err) => {
                write!(f, "nl80211 receipt transport error: {err}")
            }
        }
    }
}

impl std::error::Error for Nl80211ReceiptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NetlinkError { error, .. } => Some(error),
            Self::Transport(err) => Some(err),
            _ => None,
        }
    }
}

impl From<Nl80211Error> for Nl80211ReceiptError {
    fn from(err: Nl80211Error) -> Self {
        Self::Transport(err)
    }
}

/// Enable `netlink-proto` forwarding of successful `NLMSG_DONE` and zero-code
/// `NLMSG_ERROR` (`ACK`) frames on a **dedicated** receipt connection.
///
/// Call this on the [`Connection`] returned by
/// [`new_connection`](crate::new_connection),
/// [`new_connection_with_socket`](crate::new_connection_with_socket), or
/// [`proto::from_socket`](crate::proto::from_socket) before spawning it.
///
/// # Warning
///
/// Do **not** call this on a connection shared with existing `wl-nl80211`
/// high-level helpers (`execute()`, `execute_parsed()`, `execute_ack()`): those
/// helpers treat forwarded `DONE` messages as unexpected and any `NLMSG_ERROR`
/// (including code `0`) as an error.
pub fn enable_receipt_forwarding<S, C>(
    connection: &mut Connection<RawGenlMessage, S, C>,
) where
    S: AsyncSocket,
    C: NetlinkMessageCodec,
{
    connection.set_forward_done(true);
    connection.set_forward_ack(true);
}

#[derive(Debug, Default)]
struct ScopeTracker {
    expected_sequence: Option<u32>,
    expected_port: Option<u32>,
    observed: Option<Nl80211RequestScope>,
}

impl ScopeTracker {
    fn new(options: Nl80211ReceiptOptions) -> Self {
        Self {
            expected_sequence: options.expected_sequence,
            expected_port: options.expected_port,
            observed: None,
        }
    }

    fn check(
        &mut self,
        header: &NetlinkHeader,
    ) -> Result<Nl80211RequestScope, Nl80211ReceiptError> {
        let actual_sequence = header.sequence_number;
        let actual_port = header.port_number;

        if actual_sequence == 0 {
            return Err(Nl80211ReceiptError::ScopeMismatch {
                expected_sequence: self
                    .observed
                    .map(|s| s.sequence_number)
                    .or(self.expected_sequence),
                actual_sequence,
                expected_port: self
                    .observed
                    .map(|s| s.port_number)
                    .or(self.expected_port),
                actual_port,
            });
        }

        if let Some(expected_seq) = self.expected_sequence {
            if actual_sequence != expected_seq {
                return Err(Nl80211ReceiptError::ScopeMismatch {
                    expected_sequence: Some(expected_seq),
                    actual_sequence,
                    expected_port: self
                        .observed
                        .map(|s| s.port_number)
                        .or(self.expected_port),
                    actual_port,
                });
            }
        }

        if let Some(expected_port) = self.expected_port {
            if actual_port != expected_port {
                return Err(Nl80211ReceiptError::ScopeMismatch {
                    expected_sequence: self
                        .observed
                        .map(|s| s.sequence_number)
                        .or(self.expected_sequence),
                    actual_sequence,
                    expected_port: Some(expected_port),
                    actual_port,
                });
            }
        }

        if let Some(prev) = self.observed {
            if prev.sequence_number != actual_sequence
                || prev.port_number != actual_port
            {
                return Err(Nl80211ReceiptError::ScopeMismatch {
                    expected_sequence: Some(prev.sequence_number),
                    actual_sequence,
                    expected_port: Some(prev.port_number),
                    actual_port,
                });
            }
            Ok(prev)
        } else {
            let scope = Nl80211RequestScope {
                sequence_number: actual_sequence,
                port_number: actual_port,
            };
            self.observed = Some(scope);
            Ok(scope)
        }
    }
}

struct DumpCollector {
    scope: ScopeTracker,
    max_messages: Option<usize>,
    messages: Vec<NetlinkMessage<GenlMessage<Nl80211Message>>>,
}

impl DumpCollector {
    fn new(options: Nl80211ReceiptOptions) -> Self {
        Self {
            scope: ScopeTracker::new(options),
            max_messages: options.max_messages,
            messages: Vec::new(),
        }
    }

    fn step(
        &mut self,
        item: Result<NetlinkMessage<GenlMessage<Nl80211Message>>, Nl80211Error>,
    ) -> Result<Option<Nl80211DumpReceipt>, Nl80211ReceiptError> {
        let msg = item.map_err(Nl80211ReceiptError::Transport)?;
        let header = msg.header;

        if matches!(msg.payload, NetlinkPayload::Overrun(_)) {
            return Err(Nl80211ReceiptError::Overrun { header });
        }

        let scope = self.scope.check(&header)?;

        match msg.payload {
            NetlinkPayload::InnerMessage(_) => {
                if header.flags & NLM_F_DUMP_INTR != 0 {
                    return Err(Nl80211ReceiptError::DumpInterrupted {
                        header,
                        message_index: self.messages.len(),
                    });
                }
                if let Some(max) = self.max_messages {
                    if self.messages.len() >= max {
                        return Err(Nl80211ReceiptError::LimitExceeded {
                            max_messages: max,
                        });
                    }
                }
                self.messages.push(msg);
                Ok(None)
            }
            NetlinkPayload::Done(done) => {
                if done.code.is_some_and(|code| code != 0) {
                    return Err(Nl80211ReceiptError::NonZeroDone {
                        header,
                        done,
                    });
                }
                if header.flags & NLM_F_DUMP_INTR != 0 {
                    return Err(Nl80211ReceiptError::DumpInterrupted {
                        header,
                        message_index: self.messages.len(),
                    });
                }
                Ok(Some(Nl80211DumpReceipt {
                    scope,
                    messages: std::mem::take(&mut self.messages),
                    done_header: header,
                    done,
                }))
            }
            NetlinkPayload::Error(mut error) => {
                error.original_request.clear();
                if error.code == 0 {
                    Err(Nl80211ReceiptError::UnexpectedPayload {
                        header,
                        description: "unexpected zero-code ACK during dump",
                    })
                } else {
                    Err(Nl80211ReceiptError::NetlinkError { header, error })
                }
            }
            NetlinkPayload::Noop => {
                Err(Nl80211ReceiptError::UnexpectedPayload {
                    header,
                    description: "unexpected NLMSG_NOOP during dump",
                })
            }
            _ => Err(Nl80211ReceiptError::UnexpectedPayload {
                header,
                description: "unexpected control payload during dump",
            }),
        }
    }
}

struct AckCollector {
    scope: ScopeTracker,
    max_messages: Option<usize>,
    messages: Vec<NetlinkMessage<GenlMessage<Nl80211Message>>>,
}

impl AckCollector {
    fn new(options: Nl80211ReceiptOptions) -> Self {
        Self {
            scope: ScopeTracker::new(options),
            max_messages: options.max_messages,
            messages: Vec::new(),
        }
    }

    fn step(
        &mut self,
        item: Result<NetlinkMessage<GenlMessage<Nl80211Message>>, Nl80211Error>,
    ) -> Result<Option<Nl80211AckReceipt>, Nl80211ReceiptError> {
        let msg = item.map_err(Nl80211ReceiptError::Transport)?;
        let header = msg.header;

        if matches!(msg.payload, NetlinkPayload::Overrun(_)) {
            return Err(Nl80211ReceiptError::Overrun { header });
        }

        let scope = self.scope.check(&header)?;

        match msg.payload {
            NetlinkPayload::InnerMessage(_) => {
                if let Some(max) = self.max_messages {
                    if self.messages.len() >= max {
                        return Err(Nl80211ReceiptError::LimitExceeded {
                            max_messages: max,
                        });
                    }
                }
                self.messages.push(msg);
                Ok(None)
            }
            NetlinkPayload::Error(mut error) => {
                if error.code == 0 {
                    Ok(Some(Nl80211AckReceipt {
                        scope,
                        messages: std::mem::take(&mut self.messages),
                        ack_header: header,
                        ack: error,
                    }))
                } else {
                    error.original_request.clear();
                    Err(Nl80211ReceiptError::NetlinkError { header, error })
                }
            }
            NetlinkPayload::Done(_) => {
                Err(Nl80211ReceiptError::UnexpectedPayload {
                    header,
                    description: "unexpected NLMSG_DONE while awaiting ACK",
                })
            }
            NetlinkPayload::Noop => {
                Err(Nl80211ReceiptError::UnexpectedPayload {
                    header,
                    description: "unexpected NLMSG_NOOP while awaiting ACK",
                })
            }
            _ => Err(Nl80211ReceiptError::UnexpectedPayload {
                header,
                description: "unexpected control payload while awaiting ACK",
            }),
        }
    }
}

fn drain_unsolicited<U>(
    unsolicited: &mut U,
    closed: &mut bool,
    cx: &mut Context<'_>,
    budget: usize,
) -> Result<bool, Nl80211ReceiptError>
where
    U: Stream<
            Item = Result<
                (NetlinkMessage<RawGenlMessage>, SocketAddr),
                NetlinkProtoError,
            >,
        > + Unpin,
{
    if *closed {
        return Ok(false);
    }

    for _ in 0..budget {
        match Pin::new(&mut *unsolicited).poll_next(cx) {
            Poll::Ready(Some(Ok((msg, source)))) => {
                if matches!(msg.payload, NetlinkPayload::Overrun(_)) {
                    return Err(Nl80211ReceiptError::UnsolicitedOverrun {
                        header: msg.header,
                        source,
                    });
                }
            }
            Poll::Ready(Some(Err(err))) => {
                return Err(Nl80211ReceiptError::Transport(
                    Nl80211Error::from(GenetlinkError::from(err)),
                ));
            }
            Poll::Ready(None) => {
                *closed = true;
                return Ok(false);
            }
            Poll::Pending => return Ok(false),
        }
    }

    Ok(true)
}

async fn collect_supervised<S, U, D, R, F>(
    stream: S,
    unsolicited: &mut U,
    deadline: D,
    mut step: F,
) -> Result<R, Nl80211ReceiptError>
where
    S: Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<Nl80211Message>>,
            Nl80211Error,
        >,
    >,
    U: Stream<
            Item = Result<
                (NetlinkMessage<RawGenlMessage>, SocketAddr),
                NetlinkProtoError,
            >,
        > + Unpin,
    D: Future,
    F: FnMut(
        Result<NetlinkMessage<GenlMessage<Nl80211Message>>, Nl80211Error>,
    ) -> Result<Option<R>, Nl80211ReceiptError>,
{
    let mut stream = pin!(stream);
    let mut deadline = pin!(deadline);
    let mut unsolicited_closed = false;

    poll_fn(|cx| {
        let unsolicited_busy = match drain_unsolicited(
            unsolicited,
            &mut unsolicited_closed,
            cx,
            MAX_ITEMS_PER_POLL,
        ) {
            Ok(busy) => busy,
            Err(err) => return Poll::Ready(Err(err)),
        };

        let mut response_busy = false;
        for i in 0..MAX_ITEMS_PER_POLL {
            match stream.as_mut().poll_next(cx) {
                Poll::Ready(Some(item)) => match step(item) {
                    Ok(Some(receipt)) => {
                        if let Err(err) = drain_unsolicited(
                            unsolicited,
                            &mut unsolicited_closed,
                            cx,
                            MAX_FINAL_UNSOLICITED_DRAIN,
                        ) {
                            return Poll::Ready(Err(err));
                        }
                        return Poll::Ready(Ok(receipt));
                    }
                    Ok(None) => {
                        if i + 1 == MAX_ITEMS_PER_POLL {
                            response_busy = true;
                        }
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                },
                Poll::Ready(None) => {
                    return Poll::Ready(Err(
                        Nl80211ReceiptError::UnexpectedEof,
                    ));
                }
                Poll::Pending => break,
            }
        }

        if deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Nl80211ReceiptError::TimedOut));
        }

        if unsolicited_busy || response_busy {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

/// Collect a certified multipart nl80211 dump receipt from a raw response
/// stream (such as the stream returned by
/// [`Nl80211Handle::request`](crate::Nl80211Handle::request)).
///
/// Requires [`enable_receipt_forwarding`] (or `set_forward_done(true)`) on a
/// dedicated connection so successful `NLMSG_DONE` frames are forwarded rather
/// than suppressed as stream EOF.
pub async fn collect_dump_receipt<S>(
    stream: S,
    options: Nl80211ReceiptOptions,
) -> Result<Nl80211DumpReceipt, Nl80211ReceiptError>
where
    S: Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<Nl80211Message>>,
            Nl80211Error,
        >,
    >,
{
    let mut stream = pin!(stream);
    let mut collector = DumpCollector::new(options);

    while let Some(item) = stream.as_mut().next().await {
        if let Some(receipt) = collector.step(item)? {
            return Ok(receipt);
        }
    }

    Err(Nl80211ReceiptError::UnexpectedEof)
}

/// Bounded-wait variant of [`collect_dump_receipt`] that fails with
/// [`Nl80211ReceiptError::TimedOut`] if `deadline` resolves before `NLMSG_DONE`
/// arrives.
///
/// Dropping the response stream upon timeout cancels pending request tracking
/// in `netlink-proto`.
pub async fn collect_dump_receipt_until<S, D>(
    stream: S,
    options: Nl80211ReceiptOptions,
    deadline: D,
) -> Result<Nl80211DumpReceipt, Nl80211ReceiptError>
where
    S: Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<Nl80211Message>>,
            Nl80211Error,
        >,
    >,
    D: Future,
{
    let collect = pin!(collect_dump_receipt(stream, options));
    let deadline = pin!(deadline);
    match select(collect, deadline).await {
        Either::Left((result, _)) => result,
        Either::Right((_, _)) => Err(Nl80211ReceiptError::TimedOut),
    }
}

/// Collect a certified multipart dump receipt with bounded waiting and
/// concurrent drain supervision of `unsolicited`.
///
/// Any unmatched messages arriving on `unsolicited` (such as replies with a
/// wrong sequence number or non-kernel source port) are drained so
/// `netlink-proto`'s unbounded unsolicited channel does not grow unchecked. If
/// an unsolicited `NLMSG_OVERRUN` (for example synthesized from socket
/// `ENOBUFS`) is observed before completion, this returns
/// [`Nl80211ReceiptError::UnsolicitedOverrun`].
pub async fn collect_dump_receipt_supervised<S, U, D>(
    stream: S,
    unsolicited: &mut U,
    options: Nl80211ReceiptOptions,
    deadline: D,
) -> Result<Nl80211DumpReceipt, Nl80211ReceiptError>
where
    S: Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<Nl80211Message>>,
            Nl80211Error,
        >,
    >,
    U: Stream<
            Item = Result<
                (NetlinkMessage<RawGenlMessage>, SocketAddr),
                NetlinkProtoError,
            >,
        > + Unpin,
    D: Future,
{
    let mut collector = DumpCollector::new(options);
    collect_supervised(stream, unsolicited, deadline, |item| {
        collector.step(item)
    })
    .await
}

/// Collect a certified command acknowledgement receipt from a raw response
/// stream (such as the stream returned by
/// [`Nl80211Handle::request`](crate::Nl80211Handle::request) with `NLM_F_ACK`).
///
/// Requires [`enable_receipt_forwarding`] (or `set_forward_ack(true)`) on a
/// dedicated connection so zero-code `NLMSG_ERROR` acknowledgements are
/// forwarded rather than suppressed as stream EOF.
pub async fn collect_ack_receipt<S>(
    stream: S,
    options: Nl80211ReceiptOptions,
) -> Result<Nl80211AckReceipt, Nl80211ReceiptError>
where
    S: Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<Nl80211Message>>,
            Nl80211Error,
        >,
    >,
{
    let mut stream = pin!(stream);
    let mut collector = AckCollector::new(options);

    while let Some(item) = stream.as_mut().next().await {
        if let Some(receipt) = collector.step(item)? {
            return Ok(receipt);
        }
    }

    Err(Nl80211ReceiptError::UnexpectedEof)
}

/// Bounded-wait variant of [`collect_ack_receipt`] that fails with
/// [`Nl80211ReceiptError::TimedOut`] if `deadline` resolves before an explicit
/// zero-code `ACK` arrives.
pub async fn collect_ack_receipt_until<S, D>(
    stream: S,
    options: Nl80211ReceiptOptions,
    deadline: D,
) -> Result<Nl80211AckReceipt, Nl80211ReceiptError>
where
    S: Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<Nl80211Message>>,
            Nl80211Error,
        >,
    >,
    D: Future,
{
    let collect = pin!(collect_ack_receipt(stream, options));
    let deadline = pin!(deadline);
    match select(collect, deadline).await {
        Either::Left((result, _)) => result,
        Either::Right((_, _)) => Err(Nl80211ReceiptError::TimedOut),
    }
}

/// Collect a certified command acknowledgement receipt with bounded waiting
/// and concurrent drain supervision of `unsolicited`.
pub async fn collect_ack_receipt_supervised<S, U, D>(
    stream: S,
    unsolicited: &mut U,
    options: Nl80211ReceiptOptions,
    deadline: D,
) -> Result<Nl80211AckReceipt, Nl80211ReceiptError>
where
    S: Stream<
        Item = Result<
            NetlinkMessage<GenlMessage<Nl80211Message>>,
            Nl80211Error,
        >,
    >,
    U: Stream<
            Item = Result<
                (NetlinkMessage<RawGenlMessage>, SocketAddr),
                NetlinkProtoError,
            >,
        > + Unpin,
    D: Future,
{
    let mut collector = AckCollector::new(options);
    collect_supervised(stream, unsolicited, deadline, |item| {
        collector.step(item)
    })
    .await
}
