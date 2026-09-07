---
type: ImplementationReport
title: Raw management recorder schema and lifecycle checkpoint
description: Bounded source-specific JSONL observation and offline replay, with explicit clock, ownership and evidence limits.
resource: /design/timing/management0.gpt6a.md
tags: [nl80211, management, recording, replay, timing, privacy]
status: draft
generated: { by: "model:openai/gpt-6-astra", at: "2026-09-06" }
stale_after: 2026-12-06
sources:
  - id: authorization
    resource: file:///home/rektide/src/wifi-ptp-now/design/modernization/observation2.gpt6a.md
    title: Authorized raw-management recorder boundary
  - id: management-authority
    resource: https://github.com/torvalds/linux/tree/66498c75b4f8017f62d720d9b59675bdf3abce91
    title: Inspected management registration, frame header and fixture source pin
---

# Consequential interface checkpoint

Canonical ticket: **wifi-ptp-now:wiptpn-modern-mgmt-observe**. This work is only in
`/home/rektide/src/wl-nl80211-timing`, based on `f74804e5`. The NAN workspace and
bookmarks are not modified. Another author owns the independent build-out overview;
this report does not read or rewrite that document.

**AUTHORITY for recorder-specific frame/filter semantics:** Linux
`66498c75b4f8017f62d720d9b59675bdf3abce91`, `include/linux/ieee80211.h`,
`net/wireless/mlme.c`, `net/wireless/util.c`, and the existing source-derived
`src/tests/event.rs` fixtures. The separately verified timing UAPI/current-trunk
pin remains in `src/timing/mod.rs`; this does not relabel an unperformed complete
current-trunk management-registration audit.

## Recording schema

The example-level `wl-nl80211.management.v1` schema lives in
[`examples/management/record.rs`](/examples/management/record.rs), rather than
adding serialization derives to the public transport API. Session, registration,
observation and terminal records carry session identity, source classification,
output sequence and explicitly named **CLOCK_MONOTONIC_RAW** host observation
time. Every full-width counter/time/WDEV/cookie is a **decimal JSON string**.
Boot ID is optional with an explicit read error; no hostname is required.

Host observation time is taken when the application drains the unsolicited
receiver, not at RF arrival or an interrupt. Capture deadlines use tokio's
Instant/MONOTONIC separately. The common host clock vocabulary with the PHC
instrument does **not** establish a radio/PHC cross-timestamp or UTC relationship.

Original generic-netlink **attribute payload bytes** are retained as hex before
typed interpretation, with decoded generic/netlink headers and sender metadata.
The existing RawGenlMessage has already discarded generic-header reserved bytes,
and the dependency may reject malformed outer datagrams before this receiver;
this is not a byte-exact nlmon datagram capture. Typed decoding failures and
non-frame messages become explicit diagnostics, not vanished `parse(None)` calls.
Full management frames and optional RX/TX/ACK metadata are preserved. No TOD/TOA
unit interpretation or clock estimator is added.

## Live ownership and coexistence

Verified presets are Action subtype `0xd0` plus body prefixes **04:20** (FTM
request), **04:21** (FTM response), **0b:01** (unprotected WNM TM response), from
`ieee80211.h:1848,1855,1894,1991-1992`. Body matching starts after
`ieee80211_hdrlen()`; management ORDER adds four HT-control bytes
(`util.c:506-529`). Explicit custom filters must also be nonempty and bounded.

**Real kernel coexistence hazard:** `cfg80211_mlme_register_mgmt()`
(`mlme.c:758-772`) compares overlapping prefixes. Usually it returns EALREADY,
but when multicast flags differ it updates the existing registration without a
socket-ownership comparison. No registration-list API offers a safe preflight.
Live mode therefore requires `--confirm-filter-unclaimed`, an operator assertion
that no overlap exists; it is not machine-verified exclusivity and races remain.
There is no retry, wpad kill/bypass, multicast toggle, or cleanup of others' state.
If that assertion cannot be justified, use offline replay rather than registration.

Registered RX delivery is unicast to the matching registration's socket
(`mlme.c:1034-1057`). The pinned TX-status emitter instead uses MLME multicast
(`nl80211.c:22089-22090`), so the brief's absolute socket-only TX description is
not treated as a proven source fact. This recorder does **not join MLME** and
does not promise to observe another application's TX status. The existing typed
TX-status decoder is retained for replay or messages actually delivered.

## Lifecycle plan

A dedicated ingress task continuously drains the existing unsolicited receiver
while registration resolves. It samples RAW host time, marks observations as
registration-pending/registered, and uses a bounded application queue. Queue
overflow or oversized messages terminates capture explicitly instead of silently
dropping and continuing. Early observations are recorded immediately; they are
not buffered indefinitely waiting for ACK. Duration/event limits, registration
timeout, Ctrl-C, transport end/error and output timeout have distinct terminal
reasons. The dependency's own unbounded ingress channel remains a stated limit,
not a claimed total-memory hard bound.

Output is stdout or a **create-new mode-0600 file**, never silent overwrite.
Writes/flushes are bounded; failure may leave an incomplete JSONL session, which
offline replay must reject explicitly. Raw frames, addresses, SSIDs, boot ID and
other identity may be sensitive. Source-specific schemas and a small example
module boundary avoid a premature shared recorder framework.

# Work status

The initial schema/filter checkpoint precedes the offline and bounded live engines.
Implementation, tests and final verification will be recorded in subsequent
committed sections. No live registration is run during development.
