// SPDX-License-Identifier: MIT

mod ap;
mod auth_assoc;
mod connect;
mod connection;
mod control_port_frame;
mod cqm;
mod event;
mod iface;
mod key;
mod public_api;
mod reg;
mod roaming;
mod scan;
mod wiphy;
mod wowlan;

mod management_frame;
mod nan;
mod nan_event;
mod nan_foundation;
mod station;
mod timing;

use genetlink::RawGenlMessage;
use netlink_packet_core::{
    Emitable, NetlinkMessage, NetlinkPayload, NlasIterator, Parseable,
};
use netlink_packet_generic::{GenlHeader, GenlMessage};

use crate::{Nl80211Attr, Nl80211Event, Nl80211Message};

fn assert_attributes_fixture(expected: Vec<Nl80211Attr>, raw: &[u8]) {
    let parsed = NlasIterator::new(raw)
        .unwrap()
        .map(|nla| Nl80211Attr::parse(&nla).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(expected, parsed);

    // A dirty buffer makes the byte comparison cover NLA padding as well.
    let mut emitted = Vec::new();
    expected.as_slice().emit(&mut emitted).unwrap();
    assert_eq!(raw, emitted);
}

fn assert_event_fixture(expected: Nl80211Message, raw: &[u8]) -> Nl80211Event {
    assert_attributes_fixture(expected.attributes.clone(), &raw[20..]);

    let parsed =
        NetlinkMessage::<GenlMessage<Nl80211Message>>::deserialize(raw)
            .unwrap();
    let header = parsed.header;
    let genl = match parsed.payload {
        NetlinkPayload::InnerMessage(message) => message,
        other => panic!("unexpected netlink payload: {other:?}"),
    };
    assert_eq!(
        GenlHeader {
            cmd: expected.cmd.into(),
            version: 1,
        },
        genl.header
    );
    assert_eq!(expected, genl.payload);

    let mut emitted = NetlinkMessage::from(GenlMessage::new(
        genl.header,
        expected,
        header.message_type,
    ));
    emitted.header = header;
    let mut buffer = Vec::new();
    emitted.emit(&mut buffer).unwrap();
    assert_eq!(raw, buffer);

    let raw_message =
        NetlinkMessage::<RawGenlMessage>::deserialize(raw).unwrap();
    Nl80211Event::parse_detailed(raw_message).unwrap()
}
