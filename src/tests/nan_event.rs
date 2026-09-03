// SPDX-License-Identifier: MIT

// NAN event wire fixtures transcribed from pinned Linux kernel sources at
// torvalds/linux 66498c75b4f8017f62d720d9b59675bdf3abce91:
//
//   * include/uapi/linux/nl80211.h:1433-1704,1737-3776,7615-7746
//     defines command, attribute, function, and termination values.
//   * net/wireless/nl80211.c:17131-17320,23454-23625 defines event
//     construction order, nesting flags, conditional fields, and delivery.
//
// No nlmon captures exist for these NAN events. The full messages use 0x32 as
// a representative dynamic nl80211 family ID; all command and attribute bytes
// come from the pinned enums and construction sites.

use super::assert_event_fixture;
use crate::{
    Nl80211Attr, Nl80211ChannelWidth, Nl80211Command, Nl80211Event,
    Nl80211Message, Nl80211NanEvent, Nl80211NanFunctionAttr,
    Nl80211NanFunctionTerminationReason, Nl80211NanFunctionType,
    Nl80211NanMatchAttr,
};

const WIPHY: u32 = 0x0102_0304;
const WDEV: u64 = 0x0102_0304_0506_0708;
const IF_INDEX: u32 = 0x1122_3344;

fn source() -> Vec<Nl80211Attr> {
    vec![Nl80211Attr::Wiphy(WIPHY), Nl80211Attr::Wdev(WDEV)]
}

fn netdev_source() -> Vec<Nl80211Attr> {
    vec![
        Nl80211Attr::Wiphy(WIPHY),
        Nl80211Attr::IfIndex(IF_INDEX),
        Nl80211Attr::Wdev(WDEV),
    ]
}

#[test]
fn nan_next_dw_notification_from_kernel_source() {
    // Provenance: nl80211.h:1359-1366,1690 and nl80211.c
    // cfg80211_next_nan_dw_notif():23454-23491. This owner-unicast-only event
    // emits WIPHY, WDEV, and the next DW's MHz frequency, with no IFINDEX.
    let raw = vec![
        0x30, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x9e, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x08, 0x00, 0x26, 0x00, 0x64, 0x14, 0x00, 0x00,
    ];
    let mut attributes = source();
    attributes.push(Nl80211Attr::WiphyFreq(5220));
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanNextDwNotification,
            attributes,
        },
        &raw,
    );

    let Nl80211Event::Nan(Nl80211NanEvent::NextDw(event)) = event else {
        panic!("not a NAN next-DW event")
    };
    assert_eq!(WIPHY, event.source.wiphy);
    assert_eq!(WDEV, event.source.wdev);
    assert_eq!(5220, event.frequency_mhz);
    assert_eq!(vec![Nl80211Attr::WiphyFreq(5220)], event.channel_attributes);
}

#[test]
fn nan_cluster_joined_new_cluster_from_kernel_source() {
    // Provenance: nl80211.h:1367-1372,1691,3050-3052 and nl80211.c
    // cfg80211_nan_cluster_joined():23493-23534. The MAC carries the cluster
    // ID and NAN_NEW_CLUSTER is present only for a newly created cluster.
    // Delivery is owner-unicast when owned, otherwise NAN multicast; the
    // payload is identical and never includes IFINDEX.
    let raw = vec![
        0x38, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x9f, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x0a, 0x00, 0x06, 0x00, 0x50, 0x6f, 0x9a, 0x01,
        0x02, 0x03, 0x00, 0x00, 0x04, 0x00, 0x57, 0x01,
    ];
    let cluster_id = [0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03];
    let mut attributes = source();
    attributes
        .extend([Nl80211Attr::Mac(cluster_id), Nl80211Attr::NanNewCluster]);
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanClusterJoined,
            attributes,
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::ClusterJoined(event))
            if event.cluster_id == cluster_id && event.new_cluster
    ));
}

#[test]
fn nan_cluster_joined_existing_cluster_from_kernel_source() {
    // Provenance: nl80211.h:1367-1372,1691,3050-3052 and nl80211.c
    // cfg80211_nan_cluster_joined():23493-23534. This companion shape pins
    // NAN_NEW_CLUSTER absent when joining an existing cluster.
    let raw = vec![
        0x34, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x9f, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x0a, 0x00, 0x06, 0x00, 0x50, 0x6f, 0x9a, 0x04,
        0x05, 0x06, 0x00, 0x00,
    ];
    let cluster_id = [0x50, 0x6f, 0x9a, 0x04, 0x05, 0x06];
    let mut attributes = source();
    attributes.push(Nl80211Attr::Mac(cluster_id));
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanClusterJoined,
            attributes,
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::ClusterJoined(event))
            if event.cluster_id == cluster_id && !event.new_cluster
    ));
}

#[test]
fn nan_schedule_update_success_from_kernel_source() {
    // Provenance: nl80211.h:1386-1391,1697,3122-3125 and nl80211.c
    // cfg80211_nan_sched_update_done():17277-17320. This owner-unicast event
    // includes the zero-length success flag when the driver reports success.
    let raw = vec![
        0x2c, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xa2, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x04, 0x00, 0x65, 0x01,
    ];
    let mut attributes = source();
    attributes.push(Nl80211Attr::NanScheduleUpdateSuccess);
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanSchedUpdateDone,
            attributes,
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::ScheduleUpdateDone(event))
            if event.success
    ));
}

#[test]
fn nan_schedule_update_failure_from_kernel_source() {
    // Provenance: nl80211.h:1386-1391,1697,3122-3125 and nl80211.c
    // cfg80211_nan_sched_update_done():17277-17320. Failure is represented by
    // omission of NAN_SCHED_UPDATE_SUCCESS, not a false-valued attribute.
    let raw = vec![
        0x28, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xa2, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01,
    ];
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanSchedUpdateDone,
            attributes: source(),
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::ScheduleUpdateDone(event))
            if !event.success
    ));
}

#[test]
fn nan_ulw_update_with_blob_from_kernel_source() {
    // Provenance: nl80211.h:1411-1414,1701,3129-3131 and nl80211.c
    // cfg80211_nan_ulw_update():23536-23577. NAN_ULW=359 is emitted only for
    // non-null, non-empty driver data; this case also pins its zero padding.
    let raw = vec![
        0x30, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xa4, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x07, 0x00, 0x67, 0x01, 0x17, 0x01, 0x02, 0x00,
    ];
    let mut attributes = source();
    attributes.push(Nl80211Attr::NanUlw(vec![0x17, 0x01, 0x02]));
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanUlwUpdate,
            attributes,
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::UlwUpdate(event))
            if event.ulw == Some(vec![0x17, 0x01, 0x02])
    ));
}

#[test]
fn nan_ulw_update_without_blob_is_valid_kernel_shape() {
    // Provenance: nl80211.h:1411-1414,1701,3129-3131 and nl80211.c
    // cfg80211_nan_ulw_update():23536-23577. The `(ulw && ulw_len)` branch
    // deliberately emits no NAN_ULW attribute here, but still sends the
    // owner-unicast notification, represented as `ulw: None` rather than a
    // parse failure.
    let raw = vec![
        0x28, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xa4, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01,
    ];
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanUlwUpdate,
            attributes: source(),
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::UlwUpdate(event))
            if event.ulw.is_none() && event.message.attributes == source()
    ));
}

#[test]
fn nan_channel_evacuation_from_kernel_source() {
    // Provenance: nl80211.h:1415-1421,1703,3071-3089 and nl80211.c
    // cfg80211_nan_channel_evac():23579-23625 plus
    // nl80211_send_chandef():4606-4655. The owner-unicast event carries one
    // NLA_F_NESTED NAN_CHANNEL with the unconditional 80 MHz chandef fields;
    // its zero frequency offset remains explicitly present.
    let raw = vec![
        0x4c, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xa5, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x24, 0x00, 0x5f, 0x81, 0x08, 0x00, 0x26, 0x00,
        0x64, 0x14, 0x00, 0x00, 0x08, 0x00, 0x22, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x9f, 0x00, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0xa0, 0x00,
        0x5a, 0x14, 0x00, 0x00,
    ];
    let channel_attributes = vec![
        Nl80211Attr::WiphyFreq(5220),
        Nl80211Attr::WiphyFreqOffset(0),
        Nl80211Attr::ChannelWidth(Nl80211ChannelWidth::Mhz(80)),
        Nl80211Attr::CenterFreq1(5210),
    ];
    let mut attributes = source();
    attributes.push(Nl80211Attr::NanChannel(channel_attributes.clone()));
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanChannelEvac,
            attributes,
        },
        &raw,
    );

    let Nl80211Event::Nan(Nl80211NanEvent::ChannelEvac(event)) = event else {
        panic!("not a NAN channel-evacuation event")
    };
    assert_eq!(event.channel.frequency_mhz, 5220);
    assert_eq!(event.channel.frequency_offset_khz, Some(0));
    assert_eq!(
        event.channel.channel_width,
        Some(Nl80211ChannelWidth::Mhz(80))
    );
    assert_eq!(event.channel.center_frequency1_mhz, Some(5210));
    assert_eq!(event.channel.entry, None);
    assert_eq!(event.channel.rx_nss, None);
    assert_eq!(event.channel.to_attrs(), channel_attributes);
}

#[test]
fn nan_match_with_service_info_from_kernel_source() {
    // Provenance: nl80211.h:1128-1131,1623,7634-7746 and nl80211.c
    // cfg80211_nan_match():17131-17212. A netdev-backed source emits both
    // IFINDEX and WDEV. NAN_MATCH, LOCAL, and PEER all use unflagged nests;
    // the peer service-info child is present for non-null, non-empty data.
    // Delivery is owner-unicast when owned, otherwise NAN multicast.
    let raw = vec![
        0x74, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x78, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x08, 0x00, 0x03, 0x00, 0x44, 0x33, 0x22, 0x11,
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x0c, 0x00, 0x58, 0x00, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
        0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00,
        0x2c, 0x00, 0xf1, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x05, 0x00, 0x0f, 0x00,
        0x07, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x02, 0x00, 0x05, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0f, 0x00, 0x09, 0x00, 0x00, 0x00,
        0x07, 0x00, 0x0b, 0x00, 0xaa, 0xbb, 0xcc, 0x00,
    ];
    let functions = vec![
        Nl80211NanMatchAttr::LocalFunction(vec![
            Nl80211NanFunctionAttr::InstanceId(7),
        ]),
        Nl80211NanMatchAttr::PeerFunction(vec![
            Nl80211NanFunctionAttr::FunctionType(
                Nl80211NanFunctionType::Subscribe,
            ),
            Nl80211NanFunctionAttr::InstanceId(9),
            Nl80211NanFunctionAttr::ServiceInfo(vec![0xaa, 0xbb, 0xcc]),
        ]),
    ];
    let mut attributes = netdev_source();
    attributes.extend([
        Nl80211Attr::Cookie(0x1112_1314_1516_1718),
        Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x09]),
        Nl80211Attr::NanMatch(functions.clone()),
    ]);
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanMatch,
            attributes,
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::Match(event))
            if event.cookie == 0x1112_1314_1516_1718
                && event.peer == [0x02, 0x00, 0x00, 0x00, 0x00, 0x09]
                && event.functions == functions
    ));
}

#[test]
fn nan_match_without_service_info_from_kernel_source() {
    // Provenance: nl80211.h:1128-1131,1623,7634-7746 and nl80211.c
    // cfg80211_nan_match():17131-17212. This non-netdev companion has WDEV
    // but no IFINDEX and omits SERVICE_INFO when the producer has no blob.
    let raw = vec![
        0x64, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x78, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x0c, 0x00, 0x58, 0x00, 0x28, 0x27, 0x26, 0x25,
        0x24, 0x23, 0x22, 0x21, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x0a, 0x00, 0x00, 0x24, 0x00, 0xf1, 0x00, 0x0c, 0x00, 0x01, 0x00,
        0x05, 0x00, 0x0f, 0x00, 0x07, 0x00, 0x00, 0x00, 0x14, 0x00, 0x02, 0x00,
        0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0f, 0x00,
        0x09, 0x00, 0x00, 0x00,
    ];
    let functions = vec![
        Nl80211NanMatchAttr::LocalFunction(vec![
            Nl80211NanFunctionAttr::InstanceId(7),
        ]),
        Nl80211NanMatchAttr::PeerFunction(vec![
            Nl80211NanFunctionAttr::FunctionType(
                Nl80211NanFunctionType::Subscribe,
            ),
            Nl80211NanFunctionAttr::InstanceId(9),
        ]),
    ];
    let mut attributes = source();
    attributes.extend([
        Nl80211Attr::Cookie(0x2122_2324_2526_2728),
        Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]),
        Nl80211Attr::NanMatch(functions.clone()),
    ]);
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::NanMatch,
            attributes,
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::Match(event))
            if event.functions == functions
    ));
}

#[test]
fn nan_function_terminated_from_kernel_source() {
    // Provenance: nl80211.h:1112-1117,1621,7615-7690 and nl80211.c
    // cfg80211_nan_func_terminated():17214-17275. A netdev-backed source emits
    // IFINDEX plus WDEV, then COOKIE and an unflagged NAN_FUNC nest containing
    // INSTANCE_ID and TERM_REASON. Delivery is owner-unicast or NAN multicast.
    let raw = vec![
        0x50, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x76, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x04, 0x03, 0x02, 0x01, 0x08, 0x00, 0x03, 0x00, 0x44, 0x33, 0x22, 0x11,
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x0c, 0x00, 0x58, 0x00, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31,
        0x14, 0x00, 0xf0, 0x00, 0x05, 0x00, 0x0f, 0x00, 0x0b, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    let mut attributes = netdev_source();
    attributes.extend([
        Nl80211Attr::Cookie(0x3132_3334_3536_3738),
        Nl80211Attr::NanFunction(vec![
            Nl80211NanFunctionAttr::InstanceId(11),
            Nl80211NanFunctionAttr::TerminationReason(
                Nl80211NanFunctionTerminationReason::TtlExpired,
            ),
        ]),
    ]);
    let event = assert_event_fixture(
        Nl80211Message {
            cmd: Nl80211Command::DelNanFunction,
            attributes,
        },
        &raw,
    );

    assert!(matches!(
        event,
        Nl80211Event::Nan(Nl80211NanEvent::FunctionTerminated(event))
            if event.cookie == 0x3132_3334_3536_3738
                && event.instance_id == 11
                && event.reason == Nl80211NanFunctionTerminationReason::TtlExpired
    ));
}
