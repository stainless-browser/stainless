use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use stainless_sync_server::{
    Dashboard, Limits, Settings, Store, back_up, is_postgres, serve, unix_seconds,
};
use std::fs::OpenOptions;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use url::Url;

/// Passes encrypted data between the devices of a person. It cannot read it.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// The database file, which is created if it does not exist, or the address of a PostgreSQL
    /// database, such as postgres://user:password@host/name?sslmode=require. Prefer the environment
    /// for a password, because other users of the computer can see arguments.
    #[arg(
        long,
        env = "STAINLESS_SYNC_DATABASE",
        hide_env_values = true,
        default_value = "sync.db"
    )]
    database: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Answer requests until stopped.
    Serve(Serve),
    /// Print an invitation. Whoever has it can store one group here. It works once, for 7 days.
    Invite,
    /// Copy the database to a new file. The server can keep running.
    Backup { file: PathBuf },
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
    /// Where to listen for the dashboard. It has no HTTPS, so other computers need a reverse proxy
    /// or an SSH tunnel.
    #[arg(
        long,
        env = "STAINLESS_SYNC_DASHBOARD_LISTEN",
        default_value = "127.0.0.1:8481"
    )]
    dashboard_listen: SocketAddr,
    /// The password of the dashboard. There is no dashboard without one. Prefer the environment,
    /// because other users of the computer can see arguments.
    #[arg(
        long,
        env = "STAINLESS_SYNC_DASHBOARD_PASSWORD",
        hide_env_values = true,
        default_value = ""
    )]
    dashboard_password: String,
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

    fn dashboard(&self) -> Result<Option<(Dashboard, TcpListener)>> {
        if self.dashboard_password.is_empty() {
            return Ok(None);
        }
        let dashboard = Dashboard::new(&self.dashboard_password)?;
        let listener = listen(self.dashboard_listen)?;
        println!("The dashboard is on http://{}", self.dashboard_listen);
        Ok(Some((dashboard, listener)))
    }
}

fn listen(address: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(address).with_context(|| format!("Cannot listen on {address}"))
}

/// Copies the database to a file that only this user can read, and never over another one.
fn copy_to(database: &Path, file: &Path) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .with_context(|| format!("Cannot make {}", file.display()))?;
    back_up(database, file).inspect_err(|_| {
        if let Err(error) = std::fs::remove_file(file) {
            eprintln!("Cannot delete {}: {error}", file.display());
        }
    })
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Invite => {
            let invitation = Store::connect(&cli.database)?.invite(unix_seconds())?;
            println!("{invitation}");
        }
        Command::Backup { file } => {
            ensure!(
                !is_postgres(&cli.database),
                "Back up a PostgreSQL database with pg_dump"
            );
            copy_to(Path::new(&cli.database), &file)?;
        }
        Command::Serve(options) => {
            let settings = options.settings()?;
            let mut store = Store::connect(&cli.database)?;
            store.lock_for_server()?;
            let listener = listen(options.listen)?;
            let dashboard = options.dashboard()?;
            println!("Listening on {} for {}", options.listen, settings.url);
            serve(store, settings, listener, dashboard)?;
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
            _ => unreachable!("The arguments say serve"),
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
    #[test]
    fn a_backup_is_private_and_replaces_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let database = folder.path().join("sync.db");
        let backup = folder.path().join("backup.db");
        assert!(copy_to(&database, &backup).is_err());
        assert!(!backup.exists() && !database.exists());
        drop(Store::open(&database).unwrap());
        copy_to(&database, &backup).unwrap();
        let mode = backup.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(Store::open(&backup).is_ok());
        assert!(copy_to(&database, &backup).is_err());
    }

    #[test]
    fn the_dashboard_is_off_without_a_password() {
        let parse = |password: &str| {
            let arguments = [
                "server",
                "serve",
                "--url=https://sync.example",
                "--dashboard-listen=127.0.0.1:0",
                &format!("--dashboard-password={password}"),
            ];
            match Cli::try_parse_from(arguments).unwrap().command {
                Command::Serve(options) => options.dashboard(),
                _ => unreachable!("The arguments say serve"),
            }
        };
        assert!(parse("").unwrap().is_none());
        assert!(parse("too short").is_err());
        assert!(parse("a synthetic password").unwrap().is_some());
    }
}
