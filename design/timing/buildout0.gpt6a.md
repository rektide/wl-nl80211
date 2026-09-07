---
type: CapabilityOverview
title: What wl-nl80211 is useful for now, and the next observation-led build-out
description: Practical baseline API and example map, transport-versus-engine boundaries, safe entry points, and an ordered timing course with independent Wi-Fi uses preserved.
resource: /design/timing/buildout0.gpt6a.md
status: draft
generated: { by: "model:openai/gpt-6-astra", at: "2026-09-06" }
stale_after: 2026-12-06
tags: [rust, nl80211, wifi, observation, timing, pmsr, nan, wiptpn]
sources:
  - id: wl-baseline
    resource: file:///home/rektide/src/wl-nl80211-timing
    title: wl-nl80211 local completed baseline f74804e5561224f5a0162fc0d00cda8e32753c72
  - id: linux-authority
    resource: https://github.com/torvalds/linux/tree/df2908090cda368b01ff43709f51890076c56157
    title: Previously verified current-trunk Linux 7.3-rc2 source pin
  - id: authorized-observations
    resource: file:///home/rektide/src/wifi-ptp-now/design/modernization/observation2.gpt6a.md
    title: User direction, observation contracts, workspace and tracker ownership
---

# Short answer: useful now, not nowhere

**`wl-nl80211` is already a useful Linux Wi-Fi control, inspection and event-transport library.** It can inventory radios, inspect cached networks and link/channel statistics, submit connection/key/interface commands, and transport management frames and NAN operations. The timing work adds a usable read-only capability inspector and an executable timestamp-control request—not just enum names.

The missing layer is different for each destination: a polished diagnostic tool needs better recording and failure handling; a supplicant needs authentication and connection state machines; Wi-Fi Aware needs its discovery/data-path protocol engine; synchronization needs validated clock observations and estimation. **It is not a complete supplicant, Wi-Fi Aware engine, PTP implementation or AES67 stack.** Those limitations do not cancel the existing transport's value.

The user asked for an overview and permitted a new timing workspace, with the PTP/wireless sequence delegated to the parent. This report recommends **raw management recording plus independent PHC observation first; generic ACK-aware request/event handling and PMSR sessions next; device-specific clock adapters separately; estimation after observations exist.** Independent non-PTP courses remain worthwhile.

## Evidence and workspace boundary

- All wl source references and line numbers below describe **`f74804e5561224f5a0162fc0d00cda8e32753c72`**, the completed timing/capability baseline. They were inspected with `jj file show --ignore-working-copy -r f74804e5 PATH`, not by reading the concurrent management-observer implementation. Root-relative source links navigate the current checkout; the pin makes the cited historical lines reproducible.
- Linux facts use the already-verified **`df2908090cda368b01ff43709f51890076c56157`** pin and its retained source files. No new broad web survey or upstream-version claim was made. Earlier NAN fixtures retain their own declared authority; this overview does not repin them.
- **`/home/rektide/src/wl-nl80211-timing`** is a separate jj working directory/working-copy commit based on `f74804e5`, sharing the wl repository and history. It isolates exploratory file changes from `wl-nl80211-nan`; it is not an unrelated clone. Bookmarks are shared repository state, so isolation also requires deliberately leaving the completed `nan`/`nan-20260906` bookmarks alone. The parent owns the new timing line's bookmark management.
- Coordination stays in **`wifi-ptp-now/.beads`**, prefix **`wiptpn`**. This report belongs to **`wifi-ptp-now:wiptpn-modern-overview`**; no duplicate tracker/store is needed. Only this report is owned by its author.

# What can an application do with the baseline?

**“Executable” means a real request wrapper exists, not that it succeeded on a particular radio. “Codec” means the bytes/types are represented, not that a protocol exchange is implemented.** Hardware support, privileges, interface state and competing Wi-Fi managers still govern live operations.

| Area | Concrete useful action now | Existing API / example at the pin | Boundary, not a reason to discard it |
|---|---|---|---|
| **Radio and interface inventory** | Find PHYs, supported bands/modes/commands, interface combinations, frame types and IFINDEX/WDEV identities. Select candidate devices without reconfiguration. | `handle.wireless_physic().get()` with `.wiphy_index()`, `.if_index()` or `.wdev()` filters; `handle.interface().get(vec![])`. [Wiphy request:25–71](/src/wiphy/get.rs#L25-L71), [typed attributes:545–687](/src/attr.rs#L545-L687), [timing inspector:179–220](/examples/timing/main.rs#L179-L220). | Wiphy messages are split: one reply is not a complete radio. The timing example merges parts by explicit WIPHY. Interface identity is not UP-state inspection; advertisements are not runtime guarantees. |
| **Cached scan/BSS inspection** | Read the existing kernel BSS cache: BSSID, channel, signal, age, beacon/probe TSF and raw information elements; decode selected SSID/RSN/HT/VHT/HE elements offline. | `handle.scan().dump(ifindex)`; [`dump_nl80211_scan`:31–44](/examples/dump_nl80211_scan.rs#L31-L44); [`Nl80211BssInfo`:103–141](/src/scan/bss_info.rs#L103-L141); [`Ieee80211Elements` and element variants:14–94](/src/element.rs#L14-L94). | A cache dump does **not** initiate a scan or capture every beacon. Raw IEs deliberately survive independently of optional parsing. Cached TSF plus approximate host age is not a precise radio/host cross-timestamp. |
| **Station/link diagnostics** | Inspect peers' signal, negotiated rates, bytes/packets, retries/failures, beacon counts and aggregate airtime. Useful for connection trouble and Wi-Fi audio delivery studies before any new timing backend. | `handle.station().dump(ifindex)`; [`dump_nl80211_station`:31–44](/examples/dump_nl80211_station.rs#L31-L44); [`Nl80211StationInfo`:67–159](/src/station/station_info.rs#L67-L159). | These are driver-supplied counters/estimates, not per-packet capture or precise queue-delay measurements. Keep missing values and counter resets explicit when calculating deltas. |
| **Channel survey** | Observe frequency, noise, active/busy/RX/TX time; compare contention with packet/deadline problems. | `handle.survey().dump(Nl80211Survey::new(ifindex).radio(true).build())`; [`dump_nl80211_survey`:31–49](/examples/dump_nl80211_survey.rs#L31-L49); [survey fields:54–73](/src/survey/survey_info.rs#L54-L73). | Availability is driver-specific. Time counters are not frame timestamps; a busy ratio needs compatible counter intervals and reset handling above transport. |
| **Scanning and interface control** | Trigger or schedule scans; create/change/delete interfaces; issue channel-setting or vendor-specific commands. Useful primitives for a controlled test harness or network manager. | [`scan().trigger/schedule_start/schedule_stop_all`:26–63](/src/scan/handle.rs#L26-L63); [`interface().set/add/delete/vendor`:141–198](/src/iface/handle.rs#L141-L198); [`wireless_physic().set`:27–31](/src/wiphy/handle.rs#L27-L31). | **State-changing**, potentially disruptive. Generic vendor bytes do not implement a vendor protocol or expose internal firmware/WMI automatically. Scan acceptance is not scan completion. |
| **Connection, authentication and keys** | Submit CONNECT/DISCONNECT, separate AUTHENTICATE/ASSOCIATE, external-auth result, EAPOL control-port frame, key install/set/delete, PMK/PMKSA, rekey offload, CQM and WoWLAN requests. | [`Nl80211ConnectionHandle`:23–262](/src/connect/handle.rs#L23-L262); request builders in `src/connect/`, `key_request.rs`, `rekey_request.rs`, `cqm.rs`. | These are **executable transport hooks**, not password-to-network automation. `.wpa3_personal()` sets attributes and explicitly requires userspace SAE; it performs no SAE cryptography or four-way handshake ([request:120–138](/src/connect/request.rs#L120-L138)). Connection acceptance is not association/authorization success. |
| **Management frames and events** | Register a chosen RX type/body prefix, receive raw management bytes plus optional metadata, transmit a supplied management frame, match its reply cookie to TX status, and cancel a pending wait. Also observe configuration/scan/MLME multicast events. | `connection().register_frame/frame/cancel_frame_wait`; [`Nl80211RegisterFrame`:162–248](/src/connect/frame.rs#L162-L248); [`Nl80211FrameRequest`:130–159](/src/connect/frame.rs#L130-L159); [RX/TX event structs:13–51](/src/event.rs#L13-L51); [`nl80211_multicast`:15–38](/examples/nl80211_multicast.rs#L15-L38). | Frame registration is a socket-scoped control operation, not promiscuous monitoring. Receive filters can conflict with a running manager. Correct RX/TX delivery distinctions are below. Baseline has transport pieces, not a general durable capture instrument. |
| **NAN / Wi-Fi Aware transport** | Address NMI by WDEV, create NAN_DATA interfaces, start/stop/reconfigure NAN, manage legacy functions and local/peer schedules; transport cluster/DW/schedule/match events and station/key lifecycle. | [`nan()` handle:20–68](/src/nan/handle.rs#L20-L68); [`README`:82–105](/README.md#L82-L105); [`nan_data_path` construction example](/examples/nan_data_path.rs). | A `UserspaceDe` device needs userspace service-frame exchange, not legacy `ADD_NAN_FUNCTION`. The example is scaffolding, not NDP negotiation. NAN is a neighboring consumer/domain, **not a required module for generic Wi-Fi or timing**. |
| **TM/FTM timestamp control** | Build, inspect and execute explicit peer/all-peer hardware-timestamp enable/disable commands on a supporting netdev; preserve optional frame/ACK timestamps already delivered by the kernel. | `handle.timing().set_hw_timestamp(attrs)`; [`Nl80211HwTimestamp`:12–72](/src/timing/hw_timestamp.rs#L12-L72), [execution:104–123](/src/timing/hw_timestamp.rs#L104-L123). | Enablement is **state-changing**, not a capture request or clock reading. It requires an up, netdev-backed interface; an NMI-only WDEV is insufficient. State is not socket-owned and is not automatically disabled on drop. |
| **PMSR/FTM capability observation** | Inspect maximum peers, FTM family/modes, initiator/responder roles, infrastructure/PD types, bandwidth/preamble masks and limits. Use this to choose a real measurement topology. | `Nl80211Attr::PeerMeasurements`; [`timing::pmsr`:3–35](/src/timing/pmsr/mod.rs#L3-L35); [`examples/timing/pmsr.rs`](/examples/timing/pmsr.rs). | **Capability codecs plus an actual read-only inspector.** PEERS request/results remain opaque, and no typed active session/start/result/completion/ACK-cookie layer exists at the baseline. FTM-responder configuration/statistics attrs remain raw. Generic raw requests are an escape hatch, not a completed measurement API. |

## A useful correction: three event routes, not one

The observation brief's “TX status belongs to the transmitting socket” wording is too strong for the pinned kernel. Preserve the operator-safety intent, but use the actual routing contract:

| Traffic | Pinned delivery contract | Consequence |
|---|---|---|
| **Registered management RX** | `nl80211_send_mgmt()` uses **unicast to the registration's port ID** ([kernel:21985–22029](https://github.com/torvalds/linux/blob/df2908090cda368b01ff43709f51890076c56157/net/wireless/nl80211.c#L21985-L22029)). | Keep that connection and its unsolicited receiver alive together. An unrelated MLME multicast listener does not substitute for registration. |
| **Management FRAME_TX_STATUS** | `nl80211_frame_tx_status()` ignores zero-cookie status and sends **MLME multicast**, also when invoked by `cfg80211_mgmt_tx_status_ext()` ([kernel:22036–22115](https://github.com/torvalds/linux/blob/df2908090cda368b01ff43709f51890076c56157/net/wireless/nl80211.c#L22036-L22115)). | The transmitter's request reply supplies its cookie, but notification routing is not exclusive to that socket. A separate MLME listener may observe such notifications. A recorder that only opens `new_connection()` and registers RX does **not** thereby subscribe to TX status. Do not promise all-radio TX coverage or another application's complete exchange. |
| **PMSR results/completion** | Start records the requesting port and returns its cookie through successful extended ACK; completion is **owner-unicast**, with early completion explicitly possible ([kernel `pmsr.c`:523–582](https://github.com/torvalds/linux/blob/df2908090cda368b01ff43709f51890076c56157/net/wireless/pmsr.c#L523-L582)). | A future measurement session must drain its own request socket before awaiting start, retain early events and establish cookie correlation. MLME multicast cannot replace this route. |

The baseline connection APIs already expose both ordinary unsolicited receivers and joined multicast receivers ([`connection.rs`:67–159](/src/connection.rs#L67-L159)). Reuse them rather than building another netlink stack.

There is also a real **generic event-preservation opportunity**: management structs retain attributes, and unmodeled commands retain their decoded message, but older typed events such as `ExternalAuth`, `NewScanResults` and `ControlPortFrame` discard identities/other attributes; `Nl80211Event::parse()` returns `None` for malformed messages and netlink errors ([`event.rs`:143–268](/src/event.rs#L143-L268)). This is useful display parsing, **not lossless recording**. Capture the raw envelope first, keep decode failures, and let a typed interpretation accompany it. That improves supplicant/NAN/diagnostic consumers as well as timing.

# Safe, short entry points

Run from a checkout containing the pinned baseline or its reviewed successor. `--offline` prevents Cargo network access; it requires dependencies already cached. It does **not** make a live example stop querying the kernel. Do not add `sudo` automatically; report permission failures. Outputs may contain MAC addresses, SSIDs, identities and frame contents—redact before sharing.

## Offline / no radio I/O

```sh
# Help exits before opening a socket.
cargo run --offline --example timing -- --help

# Exercise an existing source-derived capability fixture, not a radio capture.
cargo test --offline --lib pmsr_complete_capabilities_from_kernel_emitter

# Deliberately no-op main: compile/run the NAN construction scaffold only.
cargo run --offline --example nan_data_path
```

The NAN example's `main` does not call its asynchronous flow ([lines 143–146](/examples/nan_data_path.rs#L143-L146)); silence is expected. **If adapted to invoke that flow, it creates interfaces and starts NAN**, while still omitting negotiation and rollback. Do not mistake its safe current main for a safe live lifecycle recipe.

## Read-only live inspection, when the operator selects the device

```sh
# GET_WIPHY / GET_INTERFACE only; gracefully reports no visible PHYs.
cargo run --offline --example timing

# Set IFINDEX to a real index from inventory, not a PHY number or interface name.
: "${IFINDEX:?Set IFINDEX to the selected wireless interface index}"
cargo run --offline --example dump_nl80211_scan -- "$IFINDEX"
cargo run --offline --example dump_nl80211_station -- "$IFINDEX"
cargo run --offline --example dump_nl80211_survey -- "$IFINDEX"

# Optional receive-only config/scan/MLME multicast observation, bounded to 5 s.
cargo run --offline --example nl80211_multicast -- 5
```

The baseline `dump_nl80211_{iface,wiphy,scan,station,survey}` examples print Debug output and **assert that results are nonempty**. Consequently a legitimate empty inventory/cache can panic; these examples demonstrate APIs, not polished diagnostic status reporting. The multicast example reduces messages to typed display events and silently finishes at its timeout; it is not an archival/error-complete recorder.

**Danger: do not treat all existing examples as read-only.** [`interfaces`](/examples/interfaces.rs#L51-L109) creates/deletes interfaces or sends arbitrary vendor commands; [`nl80211_set_wiphy`](/examples/nl80211_set_wiphy.rs#L36-L46) hardcodes a channel-setting request at 5180 MHz; [`nl80211_trigger_scan`](/examples/nl80211_trigger_scan.rs#L36-L55) initiates a passive scan and then sleeps before dumping. “Passive scan” still schedules radio work; it is not merely reading cached results. That sleep is not event-correlated completion. Timestamp enabling, frame registration/TX, keys, connection changes and NAN lifecycle likewise require deliberate authorization.

# The next small courses, in a useful order

| Course | What it opens | Acceptance boundary / evidence that chooses the next step |
|---|---|---|
| **1. Raw management recorder + independent onboard-PHC observer** — selected, separate authors working toward checkpoints | Replayable frame/metadata records and actual PHC/system-clock samples without betting on an ath11k PHC. PHC work can progress on a host with an existing clock even if its radio has no timing support. | Review raw-payload retention, exact-width timestamp serialization, separate named host/device clocks, finite capture/error/end records and explicit RX filters. Review PHC ioctl ABI/read-only behavior separately. Registration is not radiotap monitoring; PHC sampling does not establish a PHC↔radio relationship. **This overview has not inspected or accepted the concurrent implementations.** |
| **2. Generic ACK-aware request and event substrate** | Preserve successful ACK TLVs/cookies and meaningful failure diagnostics; correlate asynchronous operations without losing early events. Reusable outside timing. | Keep existing forwarding defaults unchanged. Baseline [`try_nl80211!`:9–20](/src/macros.rs#L9-L20) treats even successful forwarded ACKs as errors. Add an explicit path preserving outer flags, echoed-request alignment/TLV bounds, real errors and raw events; do not globally flip forwarding and break older request wrappers. |
| **3. Bounded PMSR transport/session instrument** | Run actual FTM/ranging experiments and record per-peer results plus whole-request completion; useful for ranging/localization and path-variation study even without synchronization. | Separate request/result schemas from capability schemas. Test ACK-cookie absence/failure, event-before-ACK, peer-final versus request-complete, timeout/socket loss and the verified cancellation contract. Start live work only with advertised initiator/responder capabilities and an explicitly configured peer pair. Preserve raw frames when obtainable rather than reducing everything to RTT. |
| **4. Separate radio-time adapters where evidence supports them** | TSF reads, monitor/radiotap RX timing, or the ath11k raw WMI trace may expose different useful observations when standard management timing is unavailable. | They are separate kernel/driver/capture interfaces, not additional nl80211 attributes by assumption. Validate units, epochs/reset/wrap behavior, frame association and cross-clock costs for each. Reuse recording conventions without declaring a common hardware clock. This can proceed independently of PMSR when hardware evidence favors it. |
| **5. Replay-driven pairing and estimation** | Test FTM follow-up pairing, relative phase/rate/common-view hypotheses, and eventually clock mapping with reproducible inputs. | Offline fixtures/replay belong in the recorder immediately; **physical estimation claims** wait for real observations and validated semantics. Reject absent/invalid event times rather than replacing them with zero. Preserve a software-PTP baseline, gateway and full ordinary-packet PTP as distinct possible destinations. |

Why this order rather than “finish PTP first”? The first two courses create reusable observations and transport behavior even if a firmware capability disappoints. A PHC-shaped abstraction or a clock servo created first could instead hide the exact missing relationship. What would change the order: actual capability inventory revealing a particularly accessible FTM pair, or a ready TSF/monitor backend with stronger pairing evidence. Parent review, not this table, authorizes each additional implementation slice.

## Hardware and clock limits that must stay visible

- **Intel, ath11k and mt76 offer different entry points.** The accepted [current-trunk audit](file:///home/rektide/src/wifi-ptp-now/design/modernization/trunk1.gpt6a.md) identifies firmware-gated Intel management timing/PHC and MVM PMSR paths; an ath11k AP/mesh FTM-responder path; and selected mt76 TSF/RX paths. None implies universal hardware support. RAX120 v2 firmware and installed OpenWrt/backports remain device-specific evidence to collect.
- **Standard management timestamps are optional device-clock nanoseconds.** In RX events, RX means frame receipt and TX means ACK transmission; TX-status reverses the roles to frame TX / ACK RX. Those meanings are explicit in the [pinned UAPI:2928–2939](https://github.com/torvalds/linux/blob/df2908090cda368b01ff43709f51890076c56157/include/uapi/linux/nl80211.h#L2928-L2939). They are neither ordinary UDP/L2 packet timestamps nor automatically host/TAI/UTC time.
- **Some useful existing times are intentionally coarse.** BSS `LastSeenBootTime` is documented as about **10 ms** accurate ([UAPI:5661–5663](https://github.com/torvalds/linux/blob/df2908090cda368b01ff43709f51890076c56157/include/uapi/linux/nl80211.h#L5661-L5663)). PMSR result host time is not expected to be accurate to more than **20 ms**; its AP TSF belongs to the AP the measuring interface is associated with, not necessarily the ranging peer ([UAPI:8016–8022](https://github.com/torvalds/linux/blob/df2908090cda368b01ff43709f51890076c56157/include/uapi/linux/nl80211.h#L8016-L8022)). Nanosecond storage does not imply nanosecond accuracy.
- **RTT/range is not clock offset.** Raw FTM remote TOD/TOA plus local event times may preserve information an RTT aggregate eliminates, but protocol units, follow-up pairing, validity, reference points and clock-rate treatment still need verification. A receive-only registration does not initiate an FTM exchange or guarantee the driver's offloaded exchange reaches userspace. See the [raw-FTM opportunity and ACK analysis](file:///home/rektide/src/wifi-ptp-now/design/modernization/pmsr-next1.gpt6a.md).
- **No visible radio was available for the accepted baseline checks.** Capability fixtures, a successful build and an empty live dump do not demonstrate timestamp delivery, RF accuracy or AES67 interoperability. No radio, clock, router or driver was changed for this overview.

# Keep non-PTP destinations and consumer ownership explicit

These are alternatives or parallel uses, not extra commitments hidden inside the timing work:

| Useful independent destination | Small next course reusing what exists | Who owns the additional behavior? |
|---|---|---|
| **Wi-Fi diagnostic/inventory tool** | Turn existing dumps into finite structured reports: empty/unsupported/error distinct, BSS age explicit, station/survey deltas reset-aware, raw identity retained. | A diagnostic consumer owns output, retention and polling policy; wl owns accurate messages and request results. This can deliver value immediately without a new protocol engine. |
| **Event-aware scanner / connection test harness** | Replace sleep-based completion with identity-preserving scan/result/error events; exercise explicit connect/auth/key flows in a controlled test environment. | wl owns transport and decoding. A network-manager/supplicant consumer owns credentials, SAE/EAP/handshake state, retries, roaming, coexistence and rollback. Reuse suitable crypto/protocol implementations rather than mistaking builders for them. |
| **NAN service discovery/data paths** | Feed the generic frame/event transport into the neighboring NAN protocol work; use advertised UserspaceDe versus legacy offload deliberately. | `nan-rs` owns SDF/NDP grammar, matching, negotiation and key derivation. Its [README](file:///home/rektide/src/nan-rs/README.md) identifies existing transport-free action-frame/SDF codecs, **not a completed discovery/session engine**. Generic Wi-Fi consumers need not depend on it. |
| **Ranging and relative/common-view time** | PMSR sessions can serve ranging directly; beacon/management observations can support separate relative-frequency/common-view experiments. | A measurement/session consumer owns experiment policy; a timing consumer owns clock-domain identity, pairing, assumptions, uncertainty, estimation and any later steering. Absolute time is a separate claim. |
| **AES67 delivery experiments before wireless clock discipline** | Combine station/survey observations with existing media tooling while keeping a verified wired time reference. | The audio application owns SDP/RTP, playout deadlines, sample-rate conversion and physical audio-clock behavior. wl does not own PTP networking or ADC/DAC synchronization. The [AES67 paths](file:///home/rektide/src/wifi-ptp-now/design/modernization/aes67-paths1.gpt6a.md) provide the existing-tooling course. |

Keep the current domain grouping (`iface`, `wiphy`, `scan`, `station`, `survey`, `connect`, `nan`, `timing`) rather than collecting every new concept under NAN or making a flat all-purpose Wi-Fi engine. A minimal kernel-request lifecycle/cookie contract can belong with transport; service sessions, authentication and synchronization policy belong above it. PHC/Linux clock I/O and driver-specific trace/capture adapters remain separate domains and may share observation vocabulary without sharing an assumed clock.

# Checks and cross-references

**This report's checks:** inspected pinned wl source/API/example paths; reread the retained pinned kernel emission paths (which exposed the TX-routing correction); confirmed the completed `wl-nl80211-nan` workspace's recorded Cargo/source/example state has no delta from `f74804e5`; ran its existing baseline `target/debug/examples/timing --help` and `target/debug/examples/nan_data_path` binaries, both exit 0 with no radio I/O. The latter is intentionally no-op. These are smoke checks of existing binaries, not a fresh rebuild or live-frame/PHC test. Checked 44 local link occurrences, line ranges in 29 baseline-linked source files, pinned kernel line ranges and the model filename suffix.

The accepted [capability report](file:///home/rektide/src/nan-rs/.design/timing/capabilities1.gpt6a.md) supplies the prior verification: **178 default tests, 171 no-default, 171 smol, 2 doctests**, passing Clippy and feature/example checks. This overview does not rerun that matrix or claim independent approval. The prior report also records pre-existing whole-tree formatting and strict-rustdoc failures outside the new timing work.

Relevant relationships:

- [Observation brief](file:///home/rektide/src/wifi-ptp-now/design/modernization/observation2.gpt6a.md) — authoritative requested slice/ownership; the TX-status routing paragraph above supplies a narrowly sourced correction for parent integration.
- [Synthesized assessment](file:///home/rektide/src/wifi-ptp-now/design/modernization/assessment1.gpt6a.md) — broader deployment/one-way/PTP/AES67 context; this overview adds practical library-wide uses rather than replacing that architecture.
- [Timestamp-control implementation](file:///home/rektide/src/nan-rs/.design/timing/implementation0.gpt6a.md) and [capability follow-on](file:///home/rektide/src/nan-rs/.design/timing/capabilities1.gpt6a.md) — saved implementation checkpoints, exact authority, mixed-width/nesting reconciliation and known ACK limitations.
- [Earlier NAN transport contribution map](file:///home/rektide/src/nan-rs/.design/disco/wl-nl80211-map.gpt56t.md) — prior art for preserving generic frame metadata and putting protocol policy above transport. Its older “missing” inventory is **not** the current baseline; many listed transport pieces now exist.
- [Linux clock/transport contract](file:///home/rektide/src/wifi-ptp-now/design/modernization/linux-interfaces0.gpt6a.md) — supporting separation of PHC, ordinary packet timestamps and management observations; no clock-domain join follows merely from accessing both APIs.

No source, README, index, tracker or bookmark was edited by this report's author. The parent owns final synthesis, checkpoint review and integrating the concurrent recorder/PHC results.
