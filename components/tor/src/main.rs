//! The program that the browser starts for a Relay profile. See `stainless_local_proxy::helper`
//! for how the two talk.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use stainless_local_proxy::helper::{self, MIN_PASSWORD, USER, closed, say};
use stainless_tor::ask::{self, Ask};
use stainless_tor::bridges::Bridges;
use stainless_tor::own::{self, OwnTor};
use stainless_tor::{Address, Password, State, Tor, sandbox, serve};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{BufReader, Stdin};
use tokio::net::TcpListener;
use tokio::time::timeout;
use zeroize::Zeroizing;

const MAX_REQUEST: usize = 128 * 1024;
const ASK_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(untagged)]
enum Request {
    /// For bridges, instead of connecting to Tor.
    Ask {
        ask: Ask,
    },
    Connect(Connect),
}

/// Has no `Debug`, so that the password does not end up in a log.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connect {
    /// Where a Tor on this computer takes SOCKS connections. Without it, the helper starts one.
    socks: Option<SocketAddr>,
    tor: Option<Program>,
    /// For the proxy.
    password: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Program {
    program: PathBuf,
    /// Only for this profile and only for Tor.
    data: PathBuf,
    bridges: Option<Bridges>,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    Listening {
        port: u16,
    },
    State {
        state: &'static str,
    },
    /// The connection to the Tor network. Only of a Tor that the helper started, as the next one.
    Network {
        percent: u8,
    },
    UnsafeVersion,
}

fn main() {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if let Some((first, paths)) = arguments.split_first() {
        let error = match first.to_str() {
            Some(own::BECOME) => own::become_tor(paths),
            Some(ask::BECOME) => ask::become_transport(paths),
            _ => anyhow::anyhow!("The argument is not known"),
        };
        eprintln!("Stainless Tor: {error:#}");
        std::process::exit(1);
    }
    helper::main("Stainless Tor", run());
}

async fn run() -> Result<()> {
    let mut input = BufReader::new(tokio::io::stdin());
    match helper::read_request(&mut input, MAX_REQUEST).await? {
        Request::Ask { ask } => tokio::select! {
            answer = timeout(ASK_TIMEOUT, ask::ask(&ask)) => {
                say(&answer.context("The service did not answer in time")??)
            }
            () = closed(&mut input) => Ok(()),
        },
        Request::Connect(request) => connect(request, input).await,
    }
}

async fn connect(request: Connect, mut input: BufReader<Stdin>) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("The proxy cannot listen")?;
    ensure!(
        request.password.len() >= MIN_PASSWORD,
        "The password is too short"
    );
    let (address, mut own) = match (request.socks, request.tor) {
        (Some(socks), None) => {
            ensure!(
                socks.ip().is_loopback() && socks.port() != 0,
                "The Tor has to run on this computer"
            );
            (Address::Port(socks), None)
        }
        (None, Some(tor)) => {
            let own = OwnTor::start(&tor.program, &tor.data, tor.bridges.as_ref()).await?;
            (own.address(), Some(own))
        }
        _ => bail!("The request has to name one Tor"),
    };
    // The helper itself was in contact with nothing but Tor before.
    sandbox::enter(&address).context("The sandbox did not start")?;

    let password = Arc::new(Password::new(USER, &request.password));
    let tor = Arc::new(Tor::new(address));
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
    let follow = async {
        let Some(own) = &mut own else {
            return std::future::pending().await;
        };
        loop {
            say(&match own.next().await? {
                own::Event::Network { percent } => Event::Network { percent },
                own::Event::UnsafeVersion => Event::UnsafeVersion,
            })?;
        }
    };
    tokio::select! {
        result = report => result,
        result = follow => result,
        result = serve(listener, tor, password) => result.context("The proxy has stopped"),
        () = closed(&mut input) => Ok(()),
    }
}
