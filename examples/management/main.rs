// SPDX-License-Identifier: MIT

mod filter;
mod record;

use clap::{Args, Parser, Subcommand};
use filter::{Filter, Interface, Preset};
use record::{Limits, U64};

#[derive(Parser)]
#[command(
    about = "Bounded raw nl80211 management observation and socket-free replay",
    long_about = "Raw nl80211 management observation, NOT monitor/radiotap or ath11k WMI capture. No RF TX, timestamp enablement, scanning or clock writes. Raw frames, MACs, SSIDs and boot identity may be sensitive: redact before sharing. Replay/help/fixtures never register frames."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Explicit receive registration; requires an operator-verified unclaimed
    /// filter.
    Capture(Capture),
    /// Validate recording lifecycle and re-decode raw evidence without netlink
    /// I/O.
    Replay {
        #[arg(long)]
        input: std::path::PathBuf,
        #[arg(long, default_value = "-")]
        output: String,
    },
    /// Emit a source-labeled synthetic session using existing event fixtures.
    Fixture {
        #[arg(long, default_value = "-")]
        output: String,
    },
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("identity").args(["if_index", "wdev"]).required(true)),
    group(clap::ArgGroup::new("filter").args(["preset", "match_hex"]).required(true)))]
struct Capture {
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    if_index: Option<u32>,
    #[arg(long, value_parser = parse_u64)]
    wdev: Option<u64>,
    #[arg(long, value_enum, conflicts_with = "frame_type")]
    preset: Option<Preset>,
    /// Raw management type/subtype field (e.g. 0x00d0); requires --match-hex.
    #[arg(long, value_parser = parse_u16, requires = "match_hex")]
    frame_type: Option<u16>,
    /// Nonempty 1..64-byte prefix of management FRAME BODY (not header).
    #[arg(long, requires = "frame_type")]
    match_hex: Option<String>,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=3600))]
    duration_secs: u32,
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=100_000))]
    max_events: u32,
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=30))]
    registration_timeout_secs: u32,
    /// Assert no overlapping registration exists. The kernel can modify an
    /// existing registration if multicast settings differ; ACK is not proof
    /// of ownership. Do not stop/bypass wpad to obtain a filter here.
    #[arg(long, required = true)]
    confirm_filter_unclaimed: bool,
    /// '-' is stdout; a path is created exclusively with mode 0600.
    #[arg(long, default_value = "-")]
    output: String,
}

fn parse_u64(value: &str) -> Result<u64, String> {
    let parsed = if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse()
    }
    .map_err(|e| e.to_string())?;
    if parsed == 0 {
        return Err("identity must be nonzero".into());
    }
    Ok(parsed)
}
fn parse_u16(value: &str) -> Result<u16, String> {
    if let Some(hex) = value.strip_prefix("0x") {
        u16::from_str_radix(hex, 16)
    } else {
        value.parse()
    }
    .map_err(|e| e.to_string())
}

impl Capture {
    fn filter(&self) -> anyhow::Result<Filter> {
        let interface = match (self.if_index, self.wdev) {
            (Some(value), None) => Interface::IfIndex(value),
            (None, Some(value)) => Interface::Wdev(U64(value)),
            _ => anyhow::bail!("exactly one interface identity required"),
        };
        let (frame_type, body_prefix_hex) = match self.preset {
            Some(preset) => (0xd0, hex::encode(preset.prefix())),
            None => (
                self.frame_type.context("--frame-type required")?,
                self.match_hex.clone().context("--match-hex required")?,
            ),
        };
        let filter = Filter {
            interface,
            frame_type,
            body_prefix_hex,
        };
        filter.validate()?;
        Ok(filter)
    }
    fn limits(&self) -> Limits {
        Limits {
            duration_ms: self.duration_secs * 1000,
            registration_timeout_ms: self.registration_timeout_secs * 1000,
            max_events: self.max_events,
            queue_capacity: 64,
        }
    }
}

use anyhow::Context;

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // The replay/record engine is added in the next coherent implementation
    // stage. Parsing help never initializes a runtime or opens any socket.
    match cli.command {
        Command::Capture(args) => {
            let _ = (args.filter()?, args.limits());
            anyhow::bail!("capture engine not installed yet")
        }
        _ => anyhow::bail!("offline engine not installed yet"),
    }
}
