//! The program that the browser starts for each profile with a VPN.
//!
//! It reads one line of JSON from its standard input, [`Request`], and writes one line of JSON for
//! each [`Event`]. It ends when its standard input closes, so it never outlives the browser.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use stainless_local_proxy::helper::{self, MIN_PASSWORD, USER, closed, say};
use stainless_vpn::{Config, Endpoint, MAX_CONFIG, Password, State, Tunnel, sandbox, serve};
use std::sync::Arc;
use tokio::io::BufReader;
use tokio::net::TcpListener;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// JSON writes some characters as up to six.
const MAX_REQUEST: usize = 6 * MAX_CONFIG + 1024;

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

fn main() {
    helper::main("Stainless VPN", run());
}

async fn run() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("The proxy cannot listen")?;
    sandbox::enter().context("The sandbox did not start")?;

    let mut input = BufReader::new(tokio::io::stdin());
    let request: Request = helper::read_request(&mut input, MAX_REQUEST).await?;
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
