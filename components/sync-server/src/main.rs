use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use stainless_sync_server::{Limits, Settings, Store, serve, unix_seconds};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use url::Url;

/// Passes encrypted data between the devices of a person. It cannot read it.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// The database file. It is created if it does not exist.
    #[arg(long, env = "STAINLESS_SYNC_DATABASE", default_value = "sync.db")]
    database: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Answer requests until stopped.
    Serve(Serve),
    /// Print an invitation. Whoever has it can store one group here. It works once, for 7 days.
    Invite,
}

#[derive(Args)]
struct Serve {
    /// The address that people enter on their devices, such as https://sync.example.com
    #[arg(long, env = "STAINLESS_SYNC_URL")]
    url: Url,
    /// Where to listen. Use a reverse proxy for HTTPS in front of it.
    #[arg(long, env = "STAINLESS_SYNC_LISTEN", default_value = "127.0.0.1:8480")]
    listen: SocketAddr,
    /// The most storage of a group, in MB.
    #[arg(long, env = "STAINLESS_SYNC_MAX_MEGABYTES", default_value_t = 50)]
    max_megabytes: u64,
    /// The most devices of a group.
    #[arg(long, env = "STAINLESS_SYNC_MAX_DEVICES", default_value_t = 20)]
    max_devices: usize,
    /// The most requests of a group in a minute.
    #[arg(long, env = "STAINLESS_SYNC_MAX_REQUESTS", default_value_t = 600)]
    max_requests: u32,
}

impl Serve {
    fn settings(&self) -> Result<Settings> {
        let origin = self.url.origin();
        // Devices sign the address, so both sides must write it in the same way.
        ensure!(
            origin.is_tuple() && self.url.as_str() == format!("{}/", origin.ascii_serialization()),
            "The address can only have a scheme, a host and a port: {}",
            self.url
        );
        let local = matches!(
            self.url.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]")
        );
        ensure!(
            self.url.scheme() == "https" || self.url.scheme() == "http" && local,
            "Devices only accept https, or http on localhost: {}",
            self.url
        );
        Ok(Settings {
            url: origin.ascii_serialization(),
            limits: Limits {
                bytes: self
                    .max_megabytes
                    .checked_mul(1_000_000)
                    .context("The storage limit is too large")?,
                devices: self.max_devices,
                requests: self.max_requests,
                ..Limits::default()
            },
        })
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut store = Store::open(&cli.database)?;
    match cli.command {
        Command::Invite => println!("{}", store.invite(unix_seconds())?),
        Command::Serve(options) => {
            let settings = options.settings()?;
            let listener = TcpListener::bind(options.listen)
                .with_context(|| format!("Cannot listen on {}", options.listen))?;
            println!("Listening on {} for {}", options.listen, settings.url);
            serve(store, settings, listener)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(url: &str) -> Result<String> {
        let cli = Cli::try_parse_from(["server", "serve", "--url", url])?;
        match cli.command {
            Command::Serve(options) => Ok(options.settings()?.url),
            Command::Invite => unreachable!("The arguments say serve"),
        }
    }

    #[test]
    fn only_addresses_that_devices_accept() {
        for (typed, signed) in [
            ("https://sync.example", "https://sync.example"),
            ("https://SYNC.example:443/", "https://sync.example"),
            ("https://sync.example:8443", "https://sync.example:8443"),
            ("http://localhost:8480", "http://localhost:8480"),
        ] {
            assert_eq!(url(typed).unwrap(), signed);
        }
        for refused in [
            "http://sync.example",
            "https://sync.example/path",
            "https://name@sync.example",
            "ftp://localhost",
            "sync.example",
        ] {
            assert!(url(refused).is_err(), "{refused}");
        }
    }
}
