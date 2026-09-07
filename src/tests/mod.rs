// SPDX-License-Identifier: MIT

mod auth_assoc;
mod connect;
mod control_port_frame;
mod cqm;
mod disconnect;
mod event;
mod fixtures;
mod key;
mod nan;
mod nan_capability;
mod nan_config;
mod nan_event;
mod nan_foundation;
mod nan_schedule;
mod pmsr_capability;
mod register_frame;
mod roaming;
mod scan;
mod station;
mod timing;
mod wowlan;

use genetlink::message::RawGenlMessage;
use netlink_packet_core::{
    Emitable, NetlinkMessage, NetlinkPayload, NlasIterator, Parseable,
};
use netlink_packet_generic::{GenlHeader, GenlMessage};

use crate::{Nl80211Attr, Nl80211Event, Nl80211Message};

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
    emitted.finalize();
    let mut buffer = vec![0xff; emitted.buffer_len()];
    emitted.emit(&mut buffer);
    assert_eq!(raw, buffer);

    let raw_message =
        NetlinkMessage::<RawGenlMessage>::deserialize(raw).unwrap();
    Nl80211Event::parse(raw_message).unwrap()
}
