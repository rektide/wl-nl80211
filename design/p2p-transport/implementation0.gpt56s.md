---
type: ImplementationReport
title: Lossless nl80211 management-frame transport implementation
description: Records the WNW interface-target, management-frame builder, and lossless event work for wifip2p-foundation-wnw-transport.
resource: /design/p2p-transport/implementation0.gpt56s.md
tags: [wifi, nl80211, p2p, management-frame, wdev, transport]
status: draft
generated: { by: model:openai/gpt-5.6-sol-medium, at: 2026-09-22 }
stale_after: 2026-12-22
sources:
  - id: foundation-map
    resource: https://github.com/rektide/wifi-p2p-rs/blob/main/design/foundation/init0.gpt56l.md
    title: Wi-Fi P2P foundation contribution map
    author: model:openai/gpt-5.6-luna-xhigh
  - id: shared-boundaries
    resource: https://github.com/rektide/wifi-p2p-rs/blob/main/design/foundation/shared-research-syn0.gpt56l.md
    title: Shared 802.11 schema research synthesis
    author: model:openai/gpt-5.6-luna-xhigh
  - id: wnn-donor
    resource: https://github.com/rust-netlink/wl-nl80211/tree/nan
    title: WNN generic interface and frame transport donor
---

# Lossless nl80211 management-frame transport

## Implemented boundary

Change `mvxvvrlm` (`f28ad4a6`, **Add lossless management frame transport**)
implements the generic parts of foundation slices 0, 1, 4, and 10 needed for
management-frame exchange. It deliberately does not import NAN, timing/PMSR,
TDLS, remain-on-channel, station/key overhaul, P2P protocol, or draft 802.11bn
work.

The pre-existing user document `doc/linux-wake-scheduling.md` was neither
modified nor included in the implementation commit.

## API choices

### Exactly-one request target

`Nl80211InterfaceId::{IfIndex(u32), Wdev(u64)}` is public from
`src/iface/id.rs`. Its enum shape represents exactly one identity. It provides
`if_index()`, `wdev()`, `into_attr()`, `From<u32>`, and conversion to
`Nl80211Attr`.

`Nl80211AttrsBuilder::interface_id()` removes both identity attribute kinds
before inserting one. This makes replacement deterministic even when a caller
changes target choice while building. Management-frame TX, registration, and
wait cancellation expose `new(if_index)`, `new_wdev(wdev)`, and
`for_interface(id)` constructors. No mechanical retrofit was made to
operations whose Linux semantics were not reviewed in this slice.

### Management requests

`src/connect/frame.rs` now exposes:

* TX `duration(u32)` and `dont_wait_for_ack(bool)`;
* registration `frame_match(Vec<u8>)` and `receive_multicast(bool)`;
* `Nl80211FrameWaitCancel` plus
  `Nl80211ConnectionHandle::cancel_frame_wait()`;
* WDEV-aware constructors for TX, registration, and cancellation.

The supporting ABI attributes are parsed and emitted in `src/attr.rs`,
including signed RX signal, RX-management flags, and TX/RX hardware
timestamps.

### Lossless events and correlation

`Nl80211Event::FrameReceived` and `Nl80211Event::FrameTxStatus` are distinct.
Their event structures retain raw frame bytes and the complete parsed original
attribute list as authoritative evidence. RX exposes IFINDEX, WDEV, MHz and kHz
offset, signed signal, RX flags, and hardware timestamps. TX status exposes
IFINDEX, WDEV, cookie, ACK status, hardware timestamps, and the submitted frame.

`parsed_frame()` provides the current WNW `Ieee80211Frame` parser as a derived
view. A malformed or too-short frame remains a typed RX/TX event with all raw
evidence; only the optional parsed view fails. An event without a frame remains
`Unmodeled` with its complete `Nl80211Message`.

All other unmodelled commands now use
`Nl80211Event::Unmodeled(Nl80211Message)`, replacing command-only preservation.
This also makes future commands and unknown attributes inspectable.

Frame registration is owned by the submitting netlink socket. Public event and
registration docs now state that owner-unicast/per-socket receivers must remain
alive and drained. Cookie matching is exposed but intentionally not automated:
the application owns request/event ordering and correlation policy.

## Donor adaptation

The WNN target enum, identity replacement rule, request options, and separate
RX/TX event concepts were adapted rather than copied wholesale. In particular:

* current WNW authentication, association, EAPOL, WoWLAN, CQM, and rekey event
  structures remain intact;
* current WNW's newer `Ieee80211Frame` and action/auth codecs remain intact;
* parsed IEEE frames are helpers over retained bytes rather than event storage;
* no WNN NAN commands, timing/PMSR modules, station/key changes, or older frame
  modules were imported.

## Fixtures and verification

`src/tests/management_frame.rs` uses hand-constructed netlink bytes rather than
deriving expected messages from the Rust emitter. It covers:

* exact IFINDEX/WDEV conversion and replacement in both directions;
* exact builder attribute sets for IFINDEX TX and WDEV registration/cancel;
* independent attribute bytes for duration, no-ACK-wait, signed signal, RX
  flags, multicast registration, and both timestamps;
* an RX message carrying both identities, frequency plus offset, signal, RX
  flags, timestamps, an unknown attribute, and a malformed one-byte frame;
* a WDEV-only TX-status message carrying cookie, ACK, both timestamps, raw
  frame bytes, and an unknown attribute;
* an unknown command with known and unknown attributes preserved in full.

The prior captured TX-status fixture in `src/tests/event.rs` now verifies the
typed correlation event, and existing tests were migrated from the removed
lossy variants.

Verification results:

* `cargo test management_frame -- --nocapture`: 6 passed.
* `cargo test`: 186 unit tests and 2 doc tests passed.
* `cargo clippy --all-targets --all-features -- -D warnings`: blocked by two
  pre-existing `clippy::collapsible_match` findings in untouched
  `src/eapol/kde.rs` at lines 322 and 333. No finding referenced this change.

## Compatibility impact

This is a deliberate public API break:

* `Nl80211Event::Frame(Ieee80211Frame)` becomes `FrameReceived` with raw bytes,
  metadata, and `parsed_frame()`;
* `Nl80211Event::Unknown(Nl80211Command)` becomes
  `Unmodeled(Nl80211Message)`;
* `FRAME_TX_STATUS`, formerly unknown, is now typed.

The changelog records the migration and ownership semantics. Existing
IFINDEX-only management-frame constructors remain available.

## What is now possible, and what remains outside this slice

P2P-device and ordinary netdev consumers can now register, transmit, cancel,
and correlate management frames without losing Linux metadata or unknown ABI
evidence. Malformed and future frame forms can be logged or decoded by an upper
layer without changing WNW first.

This slice does not create a P2P-device interface, start/stop it, reserve a
channel, parse P2P Public Action frames, retry transmissions, arbitrate socket
ownership, or solve event-before-reply races. The raw request reply still needs
the caller to extract its cookie, and no privileged HWSIM run was performed.

## Proposed next coherent slice

Implement foundation slice 2, P2P-device lifecycle: typed `NEW_INTERFACE`
identity response, `START_P2P_DEVICE`, `STOP_P2P_DEVICE`, explicit
owner-receiver documentation, exact constructed request/reply fixtures, and a
separately gated HWSIM exercise. Follow it with slice 3 remain-on-channel so
P2P discovery can combine a WDEV lifecycle, channel lease cookie, and the frame
transport landed here without introducing protocol policy into WNW.

## Cross-references

* [`rektide/wifi-p2p-rs` foundation map](https://github.com/rektide/wifi-p2p-rs/blob/main/design/foundation/init0.gpt56l.md#L463-L554)
  defines the generic donor seams, staged slices, and explicit exclusions this
  implementation follows.
* [`rektide/wifi-p2p-rs` shared research synthesis](https://github.com/rektide/wifi-p2p-rs/blob/main/design/foundation/shared-research-syn0.gpt56l.md#L61-L161)
  confirms that WNW remains Linux transport rather than a protocol/schema
  engine and identifies this target/event seam as the immediate implementation
  lane.
* [`CHANGELOG`](/CHANGELOG) is the public migration notice for the event variant
  break and socket ownership semantics.
