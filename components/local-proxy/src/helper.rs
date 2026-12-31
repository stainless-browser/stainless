//! The browser writes one line of JSON to the standard input of a helper, and reads one line of
//! JSON for each event. The helper ends when its input closes, so it never outlives the browser.

use crate::sandbox;
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::io::Write;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};

/// The name that the browser gives to the proxy.
pub const USER: &str = "stainless";
/// Shorter passwords could be guessed by a program on this computer.
pub const MIN_PASSWORD: usize = 32;

/// `name` is for messages about errors.
pub fn main(name: &str, run: impl Future<Output = Result<()>>) {
    let result = sandbox::no_core_dumps()
        .context("Core dumps cannot be turned off")
        .and_then(|()| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("The runtime did not start")
        })
        .and_then(|runtime| {
            let result = runtime.block_on(run);
            // The thread that waits for the standard input would hold up the end.
            runtime.shutdown_background();
            result
        });
    if let Err(error) = result {
        eprintln!("{name}: {error:#}");
        std::process::exit(1);
    }
}

pub fn say(event: &impl Serialize) -> Result<()> {
    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, event)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

pub async fn read_request<T: DeserializeOwned>(
    input: &mut (impl AsyncBufReadExt + Unpin),
    longest: usize,
) -> Result<T> {
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(longest + 1));
    input
        .take(longest as u64 + 1)
        .read_until(b'\n', &mut line)
        .await
        .context("The request cannot be read")?;
    ensure!(line.last() == Some(&b'\n'), "The request is not complete");
    // The reason could quote the request.
    serde_json::from_slice(&line).map_err(|_| anyhow::anyhow!("The request is not valid"))
}

pub async fn closed(input: &mut (impl AsyncReadExt + Unpin)) {
    let mut ignored = [0; 256];
    while input.read(&mut ignored).await.is_ok_and(|read| read > 0) {}
}
