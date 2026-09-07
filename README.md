# Rust crate for Linux wireless nl80211 netlink interface

`wl-nl80211` provides typed Rust messages and asynchronous request handles for
the Linux `nl80211` generic-netlink API.

## Management-frame timing

The generic `handle.timing().set_hw_timestamp(attributes)` request controls
TM/FTM frame and ACK hardware timestamps on supporting kernel/driver/firmware
combinations. It is not ordinary UDP/L2 socket timestamping, a PHC, a ranging
engine, or a NAN-only operation.

Inspect split-wiphy advertisements and interface identities without changing
the radio or clocks:

```sh
cargo run --example timing -- --help
cargo run --example timing
cargo run --example timing -- --wiphy 0
```

Missing attributes are reported as not advertised or unavailable, not as a
hardware verdict. The inspector includes MAC addresses and interface identities;
**redact sensitive identifiers before sharing output**.

The `timing::pmsr` capability codecs decode `PeerMeasurements` (273), its
measurement-family capability nests, and FTM capabilities including separate
ISTA/RSTA role and infrastructure/PD ranging-type domains. Limits, preamble and
bandwidth bitmaps, LTF/stream encodings, antenna counts and minimum intervals
are reported with their units and absence/zero distinctions. Peer limits for
PMSR are distinct from `MaxHwTimestampPeers` for timestamp configuration.

Attribute lists preserve duplicates, order and unknown payloads. Every modeled
PMSR capability nest emits without `NLA_F_NESTED`, following the pinned kernel;
known nests also parse the flagged form. Unknown type flags remain retained.
`Nl80211PmsrFtmAntennaCount` retains the actual wire width: `U8` matches the
pinned emitter, while `U32` preserves the competing documented shape without
narrowing or rejecting the dump. See `timing::pmsr` authority documentation for
this discrepancy and the mixed-numbering role-limit nesting.

`PEERS` and its request/result content remain raw `Other` attributes, never
decoded as capabilities. Unknown measurement families remain raw as well. No
active PMSR request, result interpretation, cookie/ACK protocol, session, PD
engine or radio configuration is added by capability decoding.

Construct a control message without any kernel I/O:

```rust
use wl_nl80211::Nl80211HwTimestamp;

let peer = [0x02, 0, 0, 0, 0, 1];
let enable = Nl80211HwTimestamp::new(7, true)
    .peer(Some(peer))
    .into_message();
let disable = Nl80211HwTimestamp::new(7, false)
    .peer(Some(peer))
    .into_message();
```

For an explicitly authorized live change, pass the builder's `.build()` output
to `handle.timing().set_hw_timestamp(...)`, await `.execute()`, and consume its
`TryStream` to completion. Success normally yields no payload (ACK only);
kernel errors are preserved. Keep the connection's default ACK forwarding:
opting into `set_forward_ack(true)` makes the shared request adapter report
even a successful ACK as `NetlinkError` with `code == None`.
The selected IFINDEX or WDEV must resolve to an
up, netdev-backed interface. A NAN management WDEV without a netdev is not
eligible. Omit `.peer(...)` or use `.peer(None)` for all peers; the kernel
requires `MaxHwTimestampPeers(0xffff)` for both all-peer enable and disable.
Enable emits a zero-length flag; disable omits it. Configuration is not
socket-owned or exclusive and is **not** disabled on drop.

Existing `FrameReceived` and `FrameTxStatus` events preserve optional `u64`
device-clock nanoseconds and the complete attributes. In RX events, RX is frame
receipt and TX is ACK transmission; in TX status, TX is frame transmission and
RX is ACK receipt. Missing timestamps are `None`, not zero. The device clock
may reset; these values are not automatically host/UTC time. Timestamp control
does not register frames. Registered RX frames require the same socket to stay
open and its unsolicited receiver to be drained; MLME multicast alone does
not provide them.

Management `FRAME_TX_STATUS`, by contrast, is **MLME multicast** in the pinned
kernel, with zero-cookie status suppressed. Subscribe before transmitting if
your application expects status; correlate using the cookie from the transmit
request reply. A plain `new_connection()` receiver is not subscribed. This
does not imply all-radio TX visibility or a complete frame exchange.

### Bounded raw management recording

The `management` example records source-tagged, versioned JSONL with raw
generic-netlink attribute payloads, complete delivered frame bytes, optional
device timestamps, and separately named **CLOCK_MONOTONIC_RAW** application
observation time. Full-width times, cookies and WDEVs use decimal strings.
These are not radio/host cross-timestamps, UTC, or decoded FTM TOD/TOA values.

Safe, socket-free entry points:

```sh
cargo run --example management -- --help
cargo run --example management -- fixture --output sample.jsonl
cargo run --example management -- replay --input sample.jsonl
```

The fixture is synthetic/source-derived, not a radio capture or valid FTM
exchange. Replay retains each original record alongside a fresh interpretation;
it rejects malformed/incomplete recording lifecycles instead of silently
discarding raw decode failures. File outputs are create-new with mode 0600;
existing recordings are never silently overwritten. Stdout is `--output -`.
**Raw frames, MACs, SSIDs, boot IDs and interface identities may be sensitive.**

For operator-selected live observation, `capture --if-index IFINDEX --preset
ftm-response` defaults to **MLME-only membership**, without REGISTER_FRAME. It
can observe matching nonzero-cookie TX statuses emitted on that group,
potentially including other applications' transmissions—not all-radio traffic.
IFINDEX/WDEV and a preset or explicit nonempty type/body-prefix filter are
required. Duration, setup timeout, event count, queue and output waits are
bounded. No RF TX, timestamp enablement, scan, interface or clock change occurs.

`--delivery registered-rx` is a separate explicit mode requiring
`--confirm-exclusive-test-interface`: use only an exclusive/disposable test
interface without competing wpad/supplicant registrations. The pinned kernel
can mutate another socket's overlapping registration when multicast settings
differ; even a successful command ACK does **not** prove ownership. There is
no multicast-toggle retry or coexistence workaround. Registered RX does not
implicitly subscribe to MLME, and neither mode is monitor/radiotap or ath11k WMI
capture. See [the recorder contract](/design/timing/management0.gpt6a.md) for
source evidence, buffering/fidelity limits and terminal-record semantics.

## Wi-Fi NAN

The crate models the current Linux Neighbor Awareness Networking (NAN, or
Wi-Fi Aware) transport API, including:

- NAN and NAN_DATA interface identities and socket ownership
- capability, extended configuration, and legacy discovery-function attributes
- start, stop, reconfiguration, local schedule, and peer schedule requests
- cluster, discovery-window, schedule, ULW, evacuation, and match events
- WDEV-addressed management-frame registration, TX, RX, status, and cancellation
- NAN NMI/NDI station lifecycle, key lifecycle, and unexpected-frame events

Create the management interface on the same connection whose unsolicited
receiver will be drained. Owner-unicast events and registered frames are sent
to that socket; joining only the `nan` multicast group is not a substitute.
See [`examples/nan_data_path.rs`](examples/nan_data_path.rs) for the generic
interface lifecycle boundary.

This crate implements the Linux ABI, not a Wi-Fi Aware Discovery Engine or NDP
handshake. On devices advertising `Nl80211NanCapabilitiesAttr::UserspaceDe`,
applications exchange NAN service discovery frames through the generic frame
API rather than using the legacy `ADD_NAN_FUNCTION` command. Service Discovery
Frame codecs, matching policy, NDP negotiation, key derivation, and IP setup
belong in a protocol engine above this crate.
