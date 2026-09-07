// SPDX-License-Identifier: MIT

//! Read-only split-wiphy timing inventory. This does not configure timestamps,
//! register/transmit frames, create interfaces, or adjust radio/host clocks.

#[cfg(any(feature = "tokio_socket", test))]
mod pmsr;

#[cfg(any(feature = "tokio_socket", test))]
use std::collections::BTreeMap;

use anyhow::{bail, Context};
#[cfg(any(feature = "tokio_socket", test))]
use wl_nl80211::{
    packet_core::Nla, Nl80211Attr, Nl80211Command, Nl80211ExtFeature,
    Nl80211Message,
};

const HELP: &str = "Read-only Wi-Fi timing advertisements
Usage: cargo run --example timing -- [--wiphy INDEX] [--help]

GET_WIPHY uses a split dump, accumulated by wiphy ID before reporting.
GET_INTERFACE supplies IFINDEX/WDEV/name/type/MAC identities, not UP state.
No radio or clock is reconfigured. No frames are registered or transmitted.
Absent attributes mean not advertised/unavailable, not a hardware verdict.
PMSR/FTM capabilities are decoded; peers/results and unknowns stay raw.
Privacy: output includes MAC addresses and identities; redact before sharing.
Build with the default tokio_socket feature to query the kernel.
";

#[derive(Debug, PartialEq, Eq)]
enum Options {
    Help,
    Inspect { wiphy: Option<u32> },
}

fn options(args: &[String]) -> anyhow::Result<Options> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(Options::Help);
    }
    match args {
        [] => Ok(Options::Inspect { wiphy: None }),
        [flag, value] if flag == "--wiphy" => Ok(Options::Inspect {
            wiphy: Some(value.parse().context("--wiphy requires a u32 index")?),
        }),
        _ => bail!("unknown arguments; use --help"),
    }
}

#[derive(Default)]
#[cfg(any(feature = "tokio_socket", test))]
struct Advertisement {
    parts: usize,
    attributes: Vec<Nl80211Attr>,
}

#[cfg(any(feature = "tokio_socket", test))]
fn wiphy_id(message: &Nl80211Message) -> Option<u32> {
    message.attributes.iter().find_map(|attribute| {
        if let Nl80211Attr::Wiphy(id) = attribute {
            Some(*id)
        } else {
            None
        }
    })
}

#[cfg(any(feature = "tokio_socket", test))]
fn add_part(
    wiphys: &mut BTreeMap<u32, Advertisement>,
    message: Nl80211Message,
) -> anyhow::Result<()> {
    let id = wiphy_id(&message).context(
        "wiphy dump part omitted WIPHY; cannot attribute capabilities",
    )?;
    let advertisement = wiphys.entry(id).or_default();
    advertisement.parts += 1;
    advertisement.attributes.extend(message.attributes);
    Ok(())
}

#[cfg(any(feature = "tokio_socket", test))]
fn presence(seen: bool, present: bool) -> &'static str {
    if present {
        "advertised"
    } else if seen {
        "not advertised"
    } else {
        "unavailable (containing attribute absent)"
    }
}

#[cfg(any(feature = "tokio_socket", test))]
fn summary(id: u32, advertisement: &Advertisement) -> String {
    let mut lines =
        vec![format!("wiphy {id} ({} split parts):", advertisement.parts)];
    let mut max_seen = false;
    let mut commands_seen = false;
    let mut commands = Vec::new();
    let mut ext_seen = false;
    let mut ftm_responder = false;
    let mut pmsr_seen = false;
    for attribute in &advertisement.attributes {
        match attribute {
            Nl80211Attr::WiphyName(name) => {
                lines.push(format!("  name: {name}"));
            }
            Nl80211Attr::MaxHwTimestampPeers(max) => {
                max_seen = true;
                let meaning = match *max {
                    u16::MAX => "all-peer configuration advertised",
                    0 => "zero advertised (unexpected in the pinned emitter)",
                    _ => "finite peer limit; MAC required even to disable",
                };
                lines.push(format!(
                    "  MAX_HW_TIMESTAMP_PEERS: {max} ({meaning})"
                ));
            }
            Nl80211Attr::SupportedCommand(values) => {
                commands_seen = true;
                commands.extend_from_slice(values);
            }
            Nl80211Attr::ExtFeatures(features) => {
                ext_seen = true;
                ftm_responder |=
                    features.contains(&Nl80211ExtFeature::EnableFtmResponder);
            }
            Nl80211Attr::PeerMeasurements(attributes) => {
                pmsr_seen = true;
                lines.extend(pmsr::lines(attributes));
            }
            Nl80211Attr::Other(raw) => {
                // AUTHORITY: src/timing/mod.rs. nl80211.h enum nl80211_attrs:
                // FTM_RESPONDER=270, FTM_RESPONDER_STATS=271,
                // PEER_MEASUREMENTS=273. Keep explicitly raw envelopes
                // inspectable too, without claiming decoded capability data.
                let kind = raw.kind() & 0x3fff;
                if matches!(kind, 270 | 271 | 273) {
                    pmsr_seen |= kind == 273;
                    let mut payload = vec![0; raw.value_len()];
                    raw.emit_value(&mut payload);
                    lines.push(format!(
                        "  unmodeled attr {kind}, raw type {:#06x}, payload hex: {}",
                        raw.kind(),
                        hex::encode(payload)
                    ));
                }
            }
            _ => {}
        }
    }
    if !max_seen {
        lines.push(
            "  MAX_HW_TIMESTAMP_PEERS: not advertised (attribute absent)"
                .into(),
        );
    }
    lines.push(format!(
        "  ENABLE_FTM_RESPONDER: {}",
        presence(ext_seen, ftm_responder)
    ));
    for command in [
        Nl80211Command::SetHwTimestamp,
        Nl80211Command::PeerMeasurementStart,
        Nl80211Command::GetFtmResponderStats,
    ] {
        lines.push(format!(
            "  supported-command {command:?}: {}",
            presence(commands_seen, commands.contains(&command))
        ));
    }
    if !pmsr_seen {
        lines.push("  PMSR capabilities: unavailable; PEER_MEASUREMENTS not advertised (attribute absent)".into());
    }
    lines.push("  Advertisements are not runtime validation; command omission is not proof of unsupported hardware.".into());
    lines.join("\n")
}

#[cfg(feature = "tokio_socket")]
async fn inspect(filter: Option<u32>) -> anyhow::Result<()> {
    use futures::{StreamExt, TryStreamExt};

    println!("Privacy: output includes MAC addresses and identities; redact before sharing.");

    let (connection, handle, mut unsolicited) = wl_nl80211::new_connection()
        .context("nl80211 connection unavailable (not a support verdict)")?;
    let connection_task = tokio::spawn(connection);
    // No groups are joined and no frames are registered. Still keep the
    // existing connection receiver drained throughout both request streams.
    let drain_task =
        tokio::spawn(
            async move { while unsolicited.next().await.is_some() {} },
        );

    let result = async {
        let mut request = handle.wireless_physic().get();
        if let Some(id) = filter {
            request = request.wiphy_index(id);
        }
        let mut replies = request.execute().await;
        let mut wiphys = BTreeMap::new();
        while let Some(reply) = replies
            .try_next()
            .await
            .context("split GET_WIPHY unavailable; no support verdict")?
        {
            add_part(&mut wiphys, reply.payload)?;
        }
        if wiphys.is_empty() {
            println!("No wiphys returned for this namespace/filter; timing capabilities unavailable.");
            return Ok(());
        }
        for (id, advertisement) in &wiphys {
            println!("{}", summary(*id, advertisement));
        }

        println!("Interface identities (UP state not queried):");
        let mut replies = handle.interface().get(Vec::new()).execute().await;
        let mut count = 0;
        while let Some(reply) = replies
            .try_next()
            .await
            .context("GET_INTERFACE unavailable; wiphy advertisements above remain observations only")?
        {
            if !wiphy_id(&reply.payload).is_some_and(|id| wiphys.contains_key(&id)) {
                continue;
            }
            count += 1;
            let identity: Vec<_> = reply.payload.attributes.iter().filter(|attr| {
                matches!(attr, Nl80211Attr::Wiphy(_) | Nl80211Attr::IfIndex(_)
                    | Nl80211Attr::Wdev(_) | Nl80211Attr::IfName(_)
                    | Nl80211Attr::IfType(_) | Nl80211Attr::Mac(_))
            }).collect();
            println!("  {identity:?}");
        }
        if count == 0 {
            println!("  No interfaces returned for the reported wiphys.");
        }
        Ok(())
    }.await;

    // End only these example tasks. No timestamp configuration was acquired,
    // and there is deliberately no disable-on-drop or other radio cleanup.
    drain_task.abort();
    connection_task.abort();
    result
}

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match options(&args)? {
        Options::Help => {
            print!("{HELP}");
            Ok(())
        }
        Options::Inspect { wiphy } => {
            #[cfg(feature = "tokio_socket")]
            {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(inspect(wiphy))
            }
            #[cfg(not(feature = "tokio_socket"))]
            {
                let _ = wiphy;
                bail!("kernel inventory requires the tokio_socket feature; --help needs no socket")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wl_nl80211::packet_core::{DefaultNla, NLA_F_NESTED};

    #[test]
    fn cli_is_read_only_and_help_needs_no_kernel() {
        assert!(HELP
            .contains("MAC addresses and identities; redact before sharing"));
        assert_eq!(Options::Help, options(&["--help".into()]).unwrap());
        assert_eq!(Options::Inspect { wiphy: None }, options(&[]).unwrap());
        assert_eq!(
            Options::Inspect { wiphy: Some(7) },
            options(&["--wiphy".into(), "7".into()]).unwrap()
        );
        assert!(options(&["--enable".into()]).is_err());
        assert!(options(&["--wiphy".into(), "-1".into()]).is_err());
    }

    #[test]
    fn split_parts_merge_by_wiphy_and_retain_raw_pmsr() {
        use wl_nl80211::{Nl80211PmsrAttr, Nl80211PmsrTypeCapabilities};

        let mut wiphys = BTreeMap::new();
        for attributes in [
            vec![Nl80211Attr::Wiphy(1), Nl80211Attr::WiphyName("phy1".into())],
            vec![Nl80211Attr::Wiphy(2)],
            vec![Nl80211Attr::Wiphy(1), Nl80211Attr::MaxHwTimestampPeers(1)],
            vec![
                Nl80211Attr::Wiphy(1),
                Nl80211Attr::Other(DefaultNla::new(
                    273 | NLA_F_NESTED,
                    vec![4, 0, 1, 0],
                )),
            ],
            vec![
                Nl80211Attr::Wiphy(1),
                Nl80211Attr::PeerMeasurements(vec![
                    Nl80211PmsrAttr::MaxPeers(4),
                    Nl80211PmsrAttr::TypeCapabilities(vec![
                        Nl80211PmsrTypeCapabilities::Ftm(vec![]),
                    ]),
                ]),
            ],
        ] {
            add_part(
                &mut wiphys,
                Nl80211Message {
                    cmd: Nl80211Command::NewWiphy,
                    attributes,
                },
            )
            .unwrap();
        }
        assert_eq!(4, wiphys[&1].parts);
        assert_eq!(1, wiphys[&2].parts);
        let first = summary(1, &wiphys[&1]);
        assert!(first.contains("MAX_HW_TIMESTAMP_PEERS: 1"));
        assert!(first.contains("raw type 0x8111, payload hex: 04000100"));
        assert!(first.contains("unmodeled attr 273"));
        assert!(first.contains("MAX_PEERS: 4 peers per measurement request"));
        assert!(first.contains("FTM: advertised capability family"));
        let second = summary(2, &wiphys[&2]);
        assert!(second.contains("MAX_HW_TIMESTAMP_PEERS: not advertised"));
        assert!(second.contains("ENABLE_FTM_RESPONDER: unavailable"));
        assert!(second.contains("PMSR capabilities: unavailable"));
    }

    #[test]
    fn missing_identity_is_not_assigned_to_previous_wiphy() {
        assert!(add_part(
            &mut BTreeMap::new(),
            Nl80211Message {
                cmd: Nl80211Command::NewWiphy,
                attributes: vec![Nl80211Attr::MaxHwTimestampPeers(1)],
            }
        )
        .is_err());
        assert_eq!("not advertised", presence(true, false));
        assert_eq!("advertised", presence(true, true));
    }
}
