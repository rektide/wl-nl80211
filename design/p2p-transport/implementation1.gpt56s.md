---
type: ImplementationReport
title: Management-frame transport boundary hardening
description: Revision-stage report for authoritative target validation, lossless malformed-event diagnostics, and complete outbound wire fixtures.
resource: /design/p2p-transport/implementation1.gpt56s.md
tags: [wifi, nl80211, p2p, management-frame, validation, diagnostics]
status: draft
generated: { by: model:openai/gpt-5.6-sol-medium, at: 2026-09-22 }
stale_after: 2026-12-22
sources:
  - id: preceding-implementation
    resource: /design/p2p-transport/implementation0.gpt56s.md
    title: Lossless nl80211 management-frame transport implementation
    author: model:openai/gpt-5.6-sol-medium
  - id: foundation-map
    resource: https://github.com/rektide/wifi-p2p-rs/blob/main/design/foundation/init0.gpt56l.md
    title: Wi-Fi P2P foundation contribution map
    author: model:openai/gpt-5.6-luna-xhigh
  - id: linux-nl80211-uapi
    resource: https://github.com/torvalds/linux/blob/66498c75b4f8017f62d720d9b59675bdf3abce91/include/uapi/linux/nl80211.h
    title: Pinned Linux nl80211 userspace ABI
    author: project:linux-kernel
---

# Management-frame transport boundary hardening

## Revision checkpoint

Change `ywnpuqrn` (`24b71721`, **Harden management frame request and event
boundaries**) applies the required review findings as a new stage after the two
preserved implementation0 commits. The unrelated user-owned
`doc/linux-wake-scheduling.md` remains outside every commit.

The revision also corrects implementation0's documentation links: cross-repo
material now uses canonical GitHub URLs and local WNW material uses
root-relative links. The implementation0 argument itself was not replaced;
this document records the new design and behavioral delta.

## Authoritative exactly-one target validation

The builder's replacement behavior was insufficient because generic
`append()`, `remove()`, and arbitrary `Vec<Nl80211Attr>` inputs could restore
both targets or remove all targets. The authoritative seam is now
`Nl80211InterfaceId::try_from_attributes()` in [`src/iface/id.rs`](/src/iface/id.rs).
It counts IFINDEX and WDEV attributes and accepts only one total identity,
rejecting:

* no identity;
* one IFINDEX plus one WDEV;
* duplicate IFINDEX attributes;
* duplicate WDEV attributes.

`Nl80211Frame::message()`, `Nl80211RegisterFrame::message()`, and
`Nl80211FrameWaitCancel::message()` expose immediate validated message
construction. More importantly, all three request `execute()` paths invoke the
same helper immediately before calling the netlink handle. Invalid arbitrary
vectors therefore produce `Nl80211Error::InvalidInterfaceTarget` as the first
returned stream error without submitting a request. They do not panic, choose
one identity, or silently drop attributes.

The generic builder remains mutable for compatibility and reuse. Its rustdoc
now explicitly states that send-time validation is authoritative.

`Nl80211InterfaceId::into_attr()` was removed. The standard
`From<Nl80211InterfaceId> for Nl80211Attr` conversion already expresses the
operation, and the extra method did not improve discoverability or enforce an
invariant.

## Malformed and transport-error events are retained

[`Nl80211Event`](/src/event.rs) now represents previously dropped receiver
payloads:

* `Malformed(Nl80211MalformedEvent)` retains the complete `RawGenlMessage`—its
  generic-netlink header, family ID, and untouched payload bytes—plus the
  `DecodeError` display text;
* `NetlinkError(ErrorMessage)` retains the complete parsed ACK/NACK payload,
  including its raw original-request header bytes;
* `Overrun(Vec<u8>)` retains `NLMSG_OVERRUN` evidence because it fits the same
  lossless receiver boundary naturally.

`DecodeError` cannot provide the existing event enum's `Clone + Eq` contract,
so the malformed record stores its complete human-readable text. The raw
message remains authoritative for re-decoding or diagnostics.

The two management-frame event records and the malformed record are now
`#[non_exhaustive]`. All newly introduced public fields, constructors, message
constructors, and error variants have rustdoc so later kernel metadata can be
added without another record-layout break.

## Independent outbound and fallback fixtures

[`src/tests/management_frame.rs`](/src/tests/management_frame.rs) now contains
ten focused tests. New fixtures include:

1. exactly-one, both, neither, and duplicate-target validation;
2. six complete generic-netlink payloads, independently written as byte
   literals, covering IFINDEX and WDEV forms of:
   * command 59, `NL80211_CMD_FRAME`;
   * command 58, `NL80211_CMD_REGISTER_FRAME`;
   * command 67, `NL80211_CMD_FRAME_WAIT_CANCEL`;
3. a malformed known IFINDEX NLA whose declared one-byte value cannot decode as
   `u32`, proving raw generic-netlink header/payload and diagnostics survive;
4. an independently constructed `NLMSG_ERROR` carrying `-EINVAL` and the
   original request header, proving `ErrorMessage` retention.

The expected outbound bytes are not generated from the crate emitter. The
fixture compares those literals against serialized validated messages, proving
both command IDs and attribute ordering/encoding.

## Compatibility and API effects

This revision adds public message constructors and error/event variants. It
also makes the newly added event records non-exhaustive, so external callers
must consume them through fields/patterns rather than constructing complete
record literals. `into_attr()` is removed in favor of `.into()` or
`Nl80211Attr::from(id)`.

Existing `new(if_index)`, `new_wdev(wdev)`, `for_interface(id)`, builder, and
handle methods remain. Existing valid requests preserve their wire format.
Invalid management-frame attribute vectors now fail rather than reaching the
kernel.

## Deferred judgment findings

### Handle placement

Management-frame methods remain on `Nl80211ConnectionHandle`. Moving them now
would create a broad compatibility and navigation change without enough other
generic radio operations to establish the right handle boundary. A focused
`Nl80211ManagementHandle` should be reconsidered when remain-on-channel,
P2P-device lifecycle, and management subscriptions are present together. At
that point, compatibility forwarding methods can make migration deliberate.

### RX/TX envelope composition

`Nl80211FrameReceivedEvent` and `Nl80211FrameTxStatusEvent` continue to repeat
IFINDEX, WDEV, frame bytes, timestamps, and original attributes. They remain
separate because their semantics and useful required fields differ: RX has
frequency/signal/RX flags, while TX has cookie/ACK correlation. Introducing a
shared public envelope now would add nesting and migration cost without a third
consumer proving the abstraction. Composition should be reconsidered if ROC or
other management events reveal a stable shared identity/raw-evidence envelope.

## Verification

* `cargo test management_frame -- --nocapture`: **10 passed**.
* `cargo test`: **190 unit tests and 2 doc tests passed**.
* `cargo clippy --all-targets --all-features -- -D warnings`: the revision has
  no new findings, but the command remains blocked by two pre-existing
  `clippy::collapsible_match` findings in untouched
  [`src/eapol/kde.rs`](/src/eapol/kde.rs), at lines 322 and 333. Per review
  direction, those unrelated warnings were not changed.

No privileged HWSIM exercise was performed.

## Next coherent slice

The previous recommendation remains: implement typed P2P-device creation and
start/stop lifecycle, then remain-on-channel transport. That work should also
decide whether the growing generic management surface has earned its own
handle, using real lifecycle and ownership needs rather than moving the three
current methods speculatively.

## Cross-references

* [Implementation stage 0](/design/p2p-transport/implementation0.gpt56s.md)
  records the original interface-target and lossless frame-event choices this
  revision hardens.
* [`rektide/wifi-p2p-rs` foundation map](https://github.com/rektide/wifi-p2p-rs/blob/main/design/foundation/init0.gpt56l.md#L463-L554)
  defines the generic slices and transport/protocol boundary retained here.
* [`CHANGELOG`](/CHANGELOG) describes the public event migration, validation,
  malformed-message retention, and ownership behavior.
