// SPDX-License-Identifier: MIT

mod auth_assoc;
mod connect;
mod control_port_frame;
mod cqm;
mod disconnect;
mod event;
mod key;
mod nan;
mod nan_capability;
mod nan_config;
mod nan_foundation;
mod register_frame;
mod roaming;
mod scan;
mod station;
mod wowlan;

use netlink_packet_core::{Emitable, NlasIterator, Parseable};

use crate::Nl80211Attr;

fn assert_attributes_fixture(expected: Vec<Nl80211Attr>, raw: &[u8]) {
    let parsed = NlasIterator::new(raw)
        .map(|nla| Nl80211Attr::parse(&nla.unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(expected, parsed);

    // A dirty buffer makes the byte comparison cover NLA padding as well.
    let mut emitted = vec![0xff; expected.as_slice().buffer_len()];
    expected.as_slice().emit(&mut emitted);
    assert_eq!(raw, emitted);
}
