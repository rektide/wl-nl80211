// SPDX-License-Identifier: MIT

use super::record::MAX_LINE;
use anyhow::{ensure, Context};
use serde::Serialize;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub const IO_TIMEOUT: Duration = Duration::from_secs(2);
pub type Output = Box<dyn AsyncWrite + Unpin + Send>;

pub async fn open(path: &str) -> anyhow::Result<Output> {
    if path == "-" {
        return Ok(Box::new(tokio::io::stdout()));
    }
    let file = tokio::time::timeout(
        IO_TIMEOUT,
        tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path),
    )
    .await
    .context("output open timeout")??;
    Ok(Box::new(file))
}

pub async fn write<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    record: &T,
) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec(record)?;
    ensure!(bytes.len() < MAX_LINE, "encoded record exceeds JSONL limit");
    bytes.push(b'\n');
    tokio::time::timeout(IO_TIMEOUT, writer.write_all(&bytes))
        .await
        .context("output write timeout; recording may be incomplete")??;
    Ok(())
}

pub async fn flush<W: AsyncWrite + Unpin>(
    writer: &mut W,
) -> anyhow::Result<()> {
    tokio::time::timeout(IO_TIMEOUT, writer.flush())
        .await
        .context("output flush timeout")??;
    Ok(())
}
