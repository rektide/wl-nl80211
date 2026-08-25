# Rust crate for Linux wireless nl80211 netlink interface

`wl-nl80211` provides typed Rust messages and asynchronous request handles for
the Linux `nl80211` generic-netlink API.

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
