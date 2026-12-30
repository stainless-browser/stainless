//! The program that the browser starts for each profile with a VPN.
//!
//! It reads one line of JSON from its standard input, [`Request`], and writes one line of JSON for
//! each [`Event`]. It ends when its standard input closes, so it never outlives the browser.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use stainless_vpn::{Config, Endpoint, MAX_CONFIG, Password, State, Tunnel, sandbox, serve};
use std::io::Write;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpListener;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// JSON writes some characters as up to six.
const MAX_REQUEST: usize = 6 * MAX_CONFIG + 1024;
/// Shorter ones could be guessed by a program on this computer.
const MIN_PASSWORD: usize = 32;
const USER: &str = "stainless";

/// Has no `Debug`, so that its keys do not end up in a log.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Request {
    /// The text of the WireGuard file.
    config: String,
    /// For the proxy. Without one, only the file is checked.
    password: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    /// The file is not usable.
    Refused {
        reason: String,
    },
    /// What the file says, without its keys.
    Config {
        server: String,
        ipv6: bool,
        skipped_commands: bool,
    },
    Listening {
        port: u16,
    },
    State {
        state: &'static str,
    },
}

fn say(event: &Event) -> Result<()> {
    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, event)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn main() {
    let result = sandbox::no_core_dumps()
        .context("Core dumps cannot be turned off")
        .and_then(|()| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("The runtime did not start")
        })
        .and_then(|runtime| {
            let result = runtime.block_on(run());
            // The thread that waits for the standard input would hold up the end.
            runtime.shutdown_background();
            result
        });
    if let Err(error) = result {
        eprintln!("Stainless VPN: {error:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("The proxy cannot listen")?;
    sandbox::enter().context("The sandbox did not start")?;

    let mut input = BufReader::new(tokio::io::stdin());
    let request = read_request(&mut input).await?;
    let config = match Config::parse(&request.config) {
        Ok(config) => config,
        Err(error) => {
            return say(&Event::Refused {
                reason: error.to_string(),
            });
        }
    };
    say(&Event::Config {
        server: match &config.endpoint {
            Endpoint::Address(address) => address.to_string(),
            Endpoint::Name(name, port) => format!("{name}:{port}"),
        },
        ipv6: config.ipv6.is_some(),
        skipped_commands: config.skipped.commands,
    })?;
    let Some(password) = &request.password else {
        return Ok(());
    };
    ensure!(password.len() >= MIN_PASSWORD, "The password is too short");
    let password = Arc::new(Password::new(USER, password));
    drop(request);

    let tunnel = Arc::new(Tunnel::start(config));
    say(&Event::Listening {
        port: listener.local_addr()?.port(),
    })?;
    let mut states = tunnel.state();
    let report = async {
        loop {
            let state = match *states.borrow_and_update() {
                State::Connecting => "connecting",
                State::On => "on",
                State::NoAnswer => "no_answer",
                State::ServerNotFound => "server_not_found",
            };
            say(&Event::State { state })?;
            states.changed().await.context("The tunnel has stopped")?;
        }
    };
    tokio::select! {
        result = report => result,
        result = serve(listener, tunnel, password) => result.context("The proxy has stopped"),
        () = closed(&mut input) => Ok(()),
    }
}

async fn read_request(input: &mut (impl AsyncBufReadExt + Unpin)) -> Result<Request> {
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(MAX_REQUEST + 1));
    input
        .take(MAX_REQUEST as u64 + 1)
        .read_until(b'\n', &mut line)
        .await
        .context("The request cannot be read")?;
    ensure!(line.last() == Some(&b'\n'), "The request is not complete");
    // The reason could quote the request.
    serde_json::from_slice(&line).map_err(|_| anyhow::anyhow!("The request is not valid"))
}

async fn closed(input: &mut (impl AsyncReadExt + Unpin)) {
    let mut ignored = [0; 256];
    while input.read(&mut ignored).await.is_ok_and(|read| read > 0) {}
}
