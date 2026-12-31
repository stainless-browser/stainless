//! The program that the browser starts for a Relay profile. See `stainless_local_proxy::helper`
//! for how the two talk.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use stainless_local_proxy::helper::{self, MIN_PASSWORD, USER, closed, say};
use stainless_tor::{Password, State, Tor, sandbox, serve};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::BufReader;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const MAX_REQUEST: usize = 1024;

/// Has no `Debug`, so that the password does not end up in a log.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    /// Where a Tor on this computer takes SOCKS connections.
    socks: SocketAddr,
    /// For the proxy.
    password: Zeroizing<String>,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    Listening { port: u16 },
    State { state: &'static str },
}

fn main() {
    helper::main("Stainless Tor", run());
}

async fn run() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("The proxy cannot listen")?;
    let mut input = BufReader::new(tokio::io::stdin());
    let request: Request = helper::read_request(&mut input, MAX_REQUEST).await?;
    ensure!(
        request.socks.ip().is_loopback() && request.socks.port() != 0,
        "The Tor has to run on this computer"
    );
    ensure!(
        request.password.len() >= MIN_PASSWORD,
        "The password is too short"
    );
    // Nothing was sent anywhere before.
    sandbox::enter(request.socks.port()).context("The sandbox did not start")?;

    let password = Arc::new(Password::new(USER, &request.password));
    let tor = Arc::new(Tor::new(request.socks));
    say(&Event::Listening {
        port: listener.local_addr()?.port(),
    })?;
    let mut states = tor.state();
    let report = async {
        let mut last = None;
        loop {
            let state = *states.borrow_and_update();
            if last != Some(state) {
                last = Some(state);
                let state = match state {
                    State::Checking => "checking",
                    State::On => "on",
                    State::NoAnswer => "no_answer",
                    State::NotTor => "not_tor",
                };
                say(&Event::State { state })?;
            }
            states.changed().await.context("The check has stopped")?;
        }
    };
    tokio::select! {
        result = report => result,
        result = serve(listener, tor, password) => result.context("The proxy has stopped"),
        () = closed(&mut input) => Ok(()),
    }
}
