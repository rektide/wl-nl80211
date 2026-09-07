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

This is the saved initial schema checkpoint. The implemented two-mode recorder
and its operation-specific ACK handling are described in the addendum below;
that addendum supersedes the initial MLME exclusion and unclaimed-filter wording.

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

# Implemented recorder checkpoint

The completed example has **two separate live delivery modes**, offline fixture
generation, and validating/re-decoding replay. No reusable public recording API
or new netlink stack was added. The user subsequently set a coordination/cost
gate: finish this recorder only, commission no new agents or review waves, and
stop. That gate is followed here.

## Delivery correction and setup confirmation

- **`capture --delivery mlme` is the default live mode**, still requiring explicit
  interface and preset/body-prefix selection. It only joins the MLME multicast
  group, sends no REGISTER_FRAME and avoids the registration mutation hazard.
  Available matching nonzero-cookie TX statuses may include other applications'
  transmissions. It does not promise all-radio traffic or exchange completeness.
- **`capture --delivery registered-rx` requires
  `--confirm-exclusive-test-interface`**: an operator assertion of an
  exclusive/disposable interface without competing wpad/supplicant registrations.
  It joins no multicast group. The documented kernel overlap hazard remains;
  the flag is not a technical coexistence workaround or proof against races.
- Only the registered-RX recorder connection enables `set_forward_ack(true)`.
  It uses the existing register-frame builder plus `handle.request`, not the
  incompatible shared `try_nl80211!` adapter. It requires an observed successful
  Error(code=None) ACK, preserving its decoded header and remainder bytes.
  EOF without ACK is failure. **ACK means command accepted, not ownership.**
- MLME group discovery uses the existing **asynchronous genetlink family
  resolver**, then adds membership on the same connection. It deliberately does
  not call the older blocking `new_multicast_connection` group-query helper.
  Group lookup, membership coordination and ACK wait are inside the finite setup
  deadline. Missing groups and connection closure are not treated as readiness.

The independent [build-out overview](/design/timing/buildout0.gpt6a.md) supplied
the useful TX-route correction and is now cited after its independent write was
committed. Public `Nl80211FrameRequest::execute`, `FrameTxStatusEvent` and README
documentation were narrowly corrected too: subscribe to MLME before transmitting
if status is needed, and use the request cookie for correlation. RX registration
and NAN/PMSR owner-unicast remain distinct.

## Actual schema and filtering

`wl-nl80211.management.v1` records contain `source`, `session_id`, sequential
decimal-string record numbers, `host_clock="CLOCK_MONOTONIC_RAW"`, and decimal
`host_observation_ns`. Sources distinguish MLME, registered RX, and synthetic
kernel-source fixtures. Session/setup/observation/end records remain separate.
Observations mark `setup_pending`, `subscription_ready`, or `command_accepted`;
none is named owned/registered successfully by implication.

Raw generic **attribute bytes** and decoded outer/generic headers are retained;
request ACKs have absent sender-address metadata because that request API does
not expose it. Unsolicited records retain actual sender port/group metadata.
Frame views retain IFINDEX/WDEV, cookie, frame hex, optional RX/TX device ns,
frequency/offset, signal, RX flags and acknowledgment state. RX device time means
frame receive and TX means ACK transmit for RX events; TX status means frame TX
and ACK RX respectively. No missing value becomes zero.

Proven typed-frame interface/prefix mismatches are omitted and counted as
`filtered`. **Unclassifiable and non-frame diagnostic messages are retained**
with raw data and indeterminate selection: the filter is not a claim that every
diagnostic can be attributed to the selected interface. This is important when
sharing MLME recordings. No TOD/TOA, SSID or address-body interpretation is needed
to retain complete delivered frame bytes.

Replay emits `wl-nl80211.management-replay.v1`, source `offline_redecode`, with
each **unchanged original record** alongside a fresh interpretation/selection.
It never substitutes the fresh interpretation for original evidence. It rejects
unsupported schema/clock labels, mixed sessions/sources, sequence gaps, malformed
hex/decimal values, oversized/truncated JSONL lines, inconsistent counters and
missing terminal records. It is not a packet transmitter or a playback timer.

## Actual bounds and failure handling

Defaults: 10-second capture budget, 3-second setup timeout, 100 recorded
observations, 64 queued application observations. CLI maxima are 3600 seconds,
30 seconds, and 100000 observations. Payloads are capped at 65536 bytes and JSONL
lines at 1 MiB. Oversized input terminates with header/size diagnostic rather
than pretending the omitted full payload was recorded.

A dedicated ingress task drains concurrently with setup and output. Overflow
stops capture; the first fault is retained instead of being overwritten by a
secondary disconnect. After stopping its own connection/ingress tasks, the tool
flushes the bounded queued tail within a 2-second budget, then writes terminal
counts (received, recorded, matched, early, filtered, discarded backlog).
No-frames after confirmed setup is distinct from setup timeout/failure or EOF
without ACK. Duration/event limits before setup confirmation yield a terminal
record but a non-success process result; cancellation remains explicit.

File open, read/write and flush waits have 2-second bounds. Capture duration
includes asynchronous socket setup but excludes output creation/host identity
reads. A pending write can add up to its I/O budget to reacting to a deadline or
Ctrl-C; tail/terminal output also has explicit budgets. OS file/stdout writes
cannot be forcibly cancelled by dropping a Tokio future, so runtime shutdown is
bounded to one further second. A stalled/broken output may leave an incomplete
file; replay detects that. These are application bounds, **not a guarantee that
the dependency's preexisting unbounded ingress queue cannot grow or that every
malformed outer netlink datagram reaches the application**.

## Files and saved stages

- [`examples/management/main.rs`](/examples/management/main.rs): clap CLI,
  pre-I/O help, explicit mode/identity/filter/limits and runtime boundary.
- [`filter.rs`](/examples/management/filter.rs),
  [`record.rs`](/examples/management/record.rs): source-backed body filters,
  source-specific schema, safe-width JSON and raw-before-typed interpretation.
- [`live.rs`](/examples/management/live.rs),
  [`lifecycle.rs`](/examples/management/lifecycle.rs): asynchronous same-socket
  membership/ACK setup, concurrent bounded ingress, failure and shutdown states.
- [`output.rs`](/examples/management/output.rs),
  [`replay.rs`](/examples/management/replay.rs),
  [`fixture.rs`](/examples/management/fixture.rs): private create-new recordings,
  validating offline replay and deterministic synthetic session generation.
- [`tests.rs`](/examples/management/tests.rs): socket-free scripted lifecycle,
  codec, output-bound/privacy and CLI coverage.
- [`src/tests/fixtures/management.rs`](/src/tests/fixtures/management.rs): four
  existing event vectors moved **unchanged**, with original event assertions
  retained. They contain NAN public-action 04:09 bodies, not valid FTM exchanges.

Saved commits before completion: **`67f68fb7`** (initial schema/filter/dependency
checkpoint), **`121dc72d`** (shared unchanged source-derived fixtures). Final
implementation and verification commits are recorded at the end of this report.

New dependencies are **dev-only**: clap 4 derive, serde/serde_json and rustix time;
the existing tokio dev dependency gained file/I/O/signal/sync/test-time features.
They implement the example, not new runtime requirements or serialization
derives on the library's public API. The latest CLI dev dependencies may require
a newer toolchain than the library's historical 1.77 minimum; no separate MSRV
claim was validated for these new examples.

# Cold-start handoff and remaining work

Final code commits: **`eeb428a3`** adds the bounded recorder/replay and public
TX-routing correction; **`32b888f6`** fixes short bodies to remain indeterminate
evidence rather than proven filter mismatches. Both preserve their predecessors
and include `wifi-ptp-now:wiptpn-modern-mgmt-observe` in their commit bodies.

## Exact verification results

The complete matrix below ran on `eeb428a3`; the final two-file short-body
correction reran all management tests in all three feature configurations and
default/no-default example clippy, with the same passing counts and no warnings.
No live capture command, membership or registration was executed.

| Check | Result |
|---|---|
| `cargo test --lib frame_` after fixture extraction | **17 passed**, 155 filtered |
| `cargo nextest run --all-targets --status-level fail --final-status-level fail` | **189 passed**, 0 skipped, 13 binaries |
| `cargo nextest run --no-default-features --lib --status-level fail --final-status-level fail` | **171 passed**, 0 skipped |
| `cargo nextest run --no-default-features --features smol_socket --lib --status-level fail --final-status-level fail` | **171 passed**, 0 skipped |
| `cargo test --example management` | **11 passed** |
| `cargo test --no-default-features --example management` | **10 passed** |
| `cargo test --no-default-features --features smol_socket --example management` | **10 passed** |
| `cargo test --doc` | **2 passed** |
| `cargo check --examples` | pass |
| `cargo clippy --all-targets -- -D warnings` | pass |
| `cargo clippy --no-default-features --lib -- -D warnings` | pass |
| `cargo clippy --no-default-features --features smol_socket --lib -- -D warnings` | pass |
| `cargo clippy --no-default-features --example management -- -D warnings` | pass |
| `cargo check --no-default-features --features smol_socket --example management` | pass; live mode still requires tokio_socket |
| Default and no-default `management --help`, plus `management capture --help` | pass without opening a netlink socket |
| CLI `fixture --output ...` then `replay --input ... --output ...` | pass, eight records; same replay passes without default features |
| Independent Node `JSON.parse` / `BigInt` verification | exact >2^53 host/device/cookie values; all eight replay originals deep-equal input records; file mode **0600** |
| Targeted rustfmt check over changed Rust files | pass |
| Full `cargo fmt --all -- --check` | fails only on existing unchanged wrapping in `src/nan/schedule.rs:128` and `src/tests/nan_event.rs:3` |

The first no-default/smol test runs warned about an unused phase accessor; the
final regression directly tests that accessor and removes the warning without
suppressing it. Strict rustdoc's previously documented unrelated broken links
were not repaired or relabeled as passing. The retained current-trunk source
subset does **not** contain `mlme.c`; its registration hazard is therefore cited
to the inspected exact local `66498c75...` pin, not claimed freshly compared to
trunk. No additional fetching/investigation was commissioned at the cost gate.

## Resume only after the parent gate

1. Start in **`/home/rektide/src/wl-nl80211-timing`**, not the preserved NAN
   workspace. Read this report and [README](/README.md). Canonical tracker remains
   `wifi-ptp-now:wiptpn-modern-mgmt-observe`; no local tracker or bookmark changes.
2. Safe exercise: `cargo run --example management -- --help`; generate a new
   fixture file with `fixture --output sample.jsonl`, then
   `replay --input sample.jsonl`. Reusing that output filename intentionally fails.
3. No live subscription or registration was run here. Hardware validation,
   competing-manager coexistence and actual timestamp delivery remain **untested**.
   Prefer operator-authorized MLME-only observation before considering registered
   RX on an exclusive test interface.
4. Parent review is the next gate. Do not initiate active FTM/PMSR exchanges,
   clock pairing/offset estimation, PHC code, new review agents or another
   implementation slice without renewed user authorization. A kernel ownership
   check, stronger outer-datagram loss reporting and broader recorder reuse are
   separate possible follow-ups, not implemented capabilities.
