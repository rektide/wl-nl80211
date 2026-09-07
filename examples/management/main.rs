// SPDX-License-Identifier: MIT

mod filter;
mod fixture;
#[cfg(any(feature = "tokio_socket", test))]
mod lifecycle;
#[cfg(feature = "tokio_socket")]
mod live;
mod output;
mod record;
mod replay;
#[cfg(test)]
mod tests;

use clap::{Args, Parser, Subcommand};
use filter::{Filter, Interface, Preset};
use record::{Delivery, Limits, U64};

#[derive(Debug, Parser)]
#[command(
    about = "Bounded raw nl80211 management observation and socket-free replay",
    long_about = "Raw nl80211 management observation, NOT monitor/radiotap or ath11k WMI capture. No RF TX, timestamp enablement, scanning or clock writes. Raw frames, MACs, SSIDs and boot identity may be sensitive: redact before sharing. Replay/help/fixtures never register frames."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// MLME-only by default; registered RX requires an exclusive test
    /// interface.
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

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("identity").args(["if_index", "wdev"]).required(true)),
    group(clap::ArgGroup::new("filter").args(["preset", "match_hex"]).required(true)))]
struct Capture {
    #[arg(long, value_enum, default_value = "mlme")]
    delivery: Delivery,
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
    /// Required for registered-rx: assert an exclusive/disposable test
    /// interface with no wpad/supplicant or other overlapping
    /// registrations. ACK does not prove ownership; the kernel can mutate
    /// an existing multicast setting.
    #[arg(long, required_if_eq("delivery", "registered-rx"))]
    confirm_exclusive_test_interface: bool,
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
    // Help exits before runtime/file/clock/socket operations.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        match cli.command {
            Command::Fixture { output } => {
                let mut writer = output::open(&output).await?;
                for record in fixture::records()? { output::write(&mut writer, &record).await?; }
                output::flush(&mut writer).await
            }
            Command::Replay { input, output } => {
                let input = tokio::time::timeout(output::IO_TIMEOUT, tokio::fs::File::open(input)).await.context("replay input open timeout")??;
                let mut writer = output::open(&output).await?;
                replay::run(tokio::io::BufReader::new(input), &mut writer).await?;
                output::flush(&mut writer).await
            }
            Command::Capture(args) => {
                let filter = args.filter()?;
                let limits = args.limits();
                limits.validate()?;
                #[cfg(feature = "tokio_socket")]
                { live::run(args, filter, limits).await }
                #[cfg(not(feature = "tokio_socket"))]
                { let _ = filter; anyhow::bail!("capture requires tokio_socket; replay/fixture/help remain offline") }
            }
        }
    });
    // OS-backed Tokio file/stdout writes cannot be forcibly cancelled. Bound
    // shutdown as well; an output failure can leave an incomplete recording.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    result
}
