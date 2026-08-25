// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, NlaBuffer, Parseable};

use crate::{
    station_message, Ieee80211ElementHtCap, Ieee80211VhtCapability,
    Nl80211Attr, Nl80211Command, Nl80211InterfaceId, Nl80211NanNdiStation,
    Nl80211NanNmiStation, Nl80211StationFlagUpdate, Nl80211StationFlags,
};

fn emit(attr: Nl80211Attr) -> Vec<u8> {
    let mut bytes = vec![0; attr.buffer_len()];
    attr.emit(&mut bytes);
    bytes
}

#[test]
fn station_attrs_parse_and_emit_exact_widths() {
    let flags = Nl80211Attr::StationFlags2(Nl80211StationFlagUpdate {
        mask: Nl80211StationFlags::Authenticated
            | Nl80211StationFlags::Associated,
        set: Nl80211StationFlags::Authenticated,
    });
    let flags_raw = emit(flags.clone());
    assert_eq!(vec![12, 0, 67, 0, 0xa0, 0, 0, 0, 0x20, 0, 0, 0], flags_raw);
    assert_eq!(
        flags,
        Nl80211Attr::parse(&NlaBuffer::new_checked(&flags_raw).unwrap())
            .unwrap()
    );

    let ht = Ieee80211ElementHtCap::parse(&[0; 26]).unwrap();
    let ht_attr = Nl80211Attr::HtCapability(ht);
    assert_eq!(32, ht_attr.buffer_len());
    let ht_raw = emit(ht_attr.clone());
    assert_eq!([30, 0, 31, 0], ht_raw[..4]);
    assert_eq!(
        ht_attr,
        Nl80211Attr::parse(&NlaBuffer::new_checked(&ht_raw).unwrap()).unwrap()
    );

    let he_attr = Nl80211Attr::HeCapability(vec![0x5a; 16]);
    let he_raw = emit(he_attr.clone());
    assert_eq!([20, 0, 13, 1], he_raw[..4]);
    assert_eq!(
        he_attr,
        Nl80211Attr::parse(&NlaBuffer::new_checked(&he_raw).unwrap()).unwrap()
    );
}

#[test]
fn checked_nan_station_roles_enforce_wire_shapes() {
    let nmi = Nl80211NanNmiStation::new(0x1122, [1, 2, 3, 4, 5, 6])
        .ht_capability(Ieee80211ElementHtCap::parse(&[0; 26]).unwrap())
        .vht_capability(Ieee80211VhtCapability::parse(&[0; 12]).unwrap())
        .he_capability(vec![0; 16])
        .unwrap()
        .build();
    assert_eq!(Nl80211Attr::Wdev(0x1122), nmi[0]);
    assert!(nmi
        .iter()
        .any(|attr| matches!(attr, Nl80211Attr::HtCapability(_))));
    assert!(nmi
        .iter()
        .any(|attr| matches!(attr, Nl80211Attr::VhtCap(_))));
    assert!(nmi
        .iter()
        .any(|attr| matches!(attr, Nl80211Attr::HeCapability(_))));
    assert!(!nmi
        .iter()
        .any(|attr| matches!(attr, Nl80211Attr::NanNmiMac(_))));
    assert!(nmi.iter().any(|attr| matches!(
        attr,
        Nl80211Attr::StationFlags2(flags)
            if flags.set.contains(Nl80211StationFlags::Authenticated)
                && flags.set.contains(Nl80211StationFlags::Associated)
                && !flags.mask.contains(Nl80211StationFlags::Wme)
    )));

    let ndi =
        Nl80211NanNdiStation::new(9, [1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .build();
    assert_eq!(Nl80211Attr::IfIndex(9), ndi[0]);
    assert!(ndi
        .iter()
        .any(|attr| matches!(attr, Nl80211Attr::NanNmiMac(_))));
    assert!(!ndi.iter().any(|attr| matches!(
        attr,
        Nl80211Attr::HtCapability(_)
            | Nl80211Attr::VhtCap(_)
            | Nl80211Attr::HeCapability(_)
    )));
    assert!(ndi.iter().any(|attr| matches!(
        attr,
        Nl80211Attr::StationFlags2(flags)
            if !flags.mask.contains(Nl80211StationFlags::Wme)
    )));
}

#[test]
fn exact_station_lifecycle_messages_target_wdev_and_ifindex() {
    let peer = [1, 2, 3, 4, 5, 6];
    for command in [
        Nl80211Command::NewStation,
        Nl80211Command::SetStation,
        Nl80211Command::DelStation,
    ] {
        let message = station_message(
            command,
            Nl80211InterfaceId::Wdev(0x1122),
            peer,
            Vec::new(),
        );
        assert_eq!(command, message.cmd);
        assert_eq!(
            vec![Nl80211Attr::Wdev(0x1122), Nl80211Attr::Mac(peer)],
            message.attributes
        );
        let mut raw = vec![0; message.buffer_len()];
        message.emit(&mut raw);
        assert_eq!(
            vec![
                12, 0, 153, 0, 0x22, 0x11, 0, 0, 0, 0, 0, 0, 10, 0, 6, 0, 1, 2,
                3, 4, 5, 6, 0, 0,
            ],
            raw
        );
    }

    let message = station_message(
        Nl80211Command::NewStation,
        Nl80211InterfaceId::IfIndex(9),
        peer,
        Vec::new(),
    );
    assert_eq!(Nl80211Attr::IfIndex(9), message.attributes[0]);
}
