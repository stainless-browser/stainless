use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use stainless_sync::{Kind, PairingCode, RecoveryKey, to_hex};
use stainless_sync_client::{Device, Folder, Server, id_of};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Tries a Stainless sync server with short texts. It is not for real data: the folder of a device
/// has its keys and texts unencrypted.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// The folder of this device. Two folders are two devices.
    #[arg(long, env = "STAINLESS_SYNC_DEVICE")]
    device: PathBuf,
    /// A PEM file of a certificate authority that this computer does not know.
    #[arg(long, env = "STAINLESS_SYNC_CERTIFICATE")]
    certificate: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Address {
    /// The address of the server, such as https://sync.example.com
    #[arg(long)]
    server: String,
}

#[derive(Subcommand)]
enum Command {
    /// Start with this device and an invitation. Prints the recovery key.
    Create {
        #[command(flatten)]
        address: Address,
        #[arg(long)]
        invitation: String,
    },
    /// Show a code for a new device, and ask before adding it.
    Add,
    /// Join with a code, which is read from the terminal.
    Join {
        #[command(flatten)]
        address: Address,
        /// The name that the other device shows.
        #[arg(long)]
        name: String,
    },
    /// Start again with the recovery key, which is read from the terminal. Removes all other
    /// devices.
    Recover {
        #[command(flatten)]
        address: Address,
    },
    /// List the devices.
    Devices,
    /// Remove another device.
    Remove { id: String },
    /// Send a text to the other devices.
    Send { kind: KindName, text: String },
    /// Fetch what is new and print all texts of a kind.
    Receive {
        kind: KindName,
        /// Wait up to that many seconds for something new.
        #[arg(long, default_value_t = 0)]
        wait: u64,
    },
    /// Replace the batches of a kind on the server with one snapshot.
    Snapshot { kind: KindName },
}

#[derive(Clone, Copy, ValueEnum)]
enum KindName {
    Bookmarks,
    Settings,
}

impl From<KindName> for Kind {
    fn from(name: KindName) -> Self {
        match name {
            KindName::Bookmarks => Self::Bookmarks,
            KindName::Settings => Self::Settings,
        }
    }
}

fn ask(question: &str) -> Result<Zeroizing<String>> {
    eprint!("{question} ");
    io::stderr().flush()?;
    let mut line = Zeroizing::new(String::new());
    let read = io::stdin().lock().read_line(&mut line)?;
    ensure!(read > 0, "There is no answer");
    Ok(Zeroizing::new(line.trim().to_owned()))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let certificate = match &cli.certificate {
        Some(path) => {
            Some(std::fs::read(path).with_context(|| format!("Cannot read {}", path.display()))?)
        }
        None => None,
    };
    let certificate = certificate.as_deref();
    let folder = Folder::open(&cli.device)?;
    let connect = |address: &Address| Server::new(&address.server, certificate);
    match cli.command {
        Command::Create {
            address,
            invitation,
        } => {
            let device = Device::create(folder, connect(&address)?, &invitation, |recovery| {
                println!("Recovery key: {}", *recovery.to_text());
                Ok(())
            })?;
            println!("Device: {}", to_hex(&device.id()));
        }
        Command::Join { address, name } => {
            let code = ask("Code:")?;
            let code = PairingCode::from_text(&code).context("The code is mistyped")?;
            let device = Device::join(folder, connect(&address)?, &code, &name)?;
            println!("Device: {}", to_hex(&device.id()));
        }
        Command::Recover { address } => {
            let key = ask("Recovery key:")?;
            let key = RecoveryKey::from_text(&key).context("The recovery key is mistyped")?;
            let device = Device::recover(folder, connect(&address)?, &key)?;
            println!("Device: {}", to_hex(&device.id()));
        }
        command => use_device(&mut Device::open(folder, certificate)?, command)?,
    }
    Ok(())
}

fn use_device(device: &mut Device, command: Command) -> Result<()> {
    device.send_pending()?;
    match command {
        Command::Add => {
            let code = device.offer()?;
            println!(
                "Code for the new device, for 10 minutes: {}",
                *code.to_text()
            );
            let added = device.add(&code, |name| {
                Ok(matches!(
                    ask(&format!("Add \"{name}\"? [y/N]"))?.as_str(),
                    "y" | "Y" | "yes"
                ))
            })?;
            if !added {
                bail!("The device was not added");
            }
            println!("Added");
        }
        Command::Devices => {
            device.receive(0)?;
            for (id, added) in device.devices() {
                let this = if id == device.id() { " (this one)" } else { "" };
                println!("{} added at {added}{this}", to_hex(&id));
            }
        }
        Command::Remove { id } => device.remove(&id_of(&id)?)?,
        Command::Send { kind, text } => device.send(kind.into(), &text)?,
        Command::Receive { kind, wait } => {
            device.receive(wait)?;
            for item in device.items(kind.into()) {
                println!("{}", item.text);
            }
        }
        Command::Snapshot { kind } => device.send_snapshot(kind.into())?,
        Command::Create { .. } | Command::Join { .. } | Command::Recover { .. } => {
            unreachable!("They need no device")
        }
    }
    Ok(())
}
