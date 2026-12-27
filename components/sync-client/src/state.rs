//! What a device remembers, in one private file.

use crate::Server;
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use stainless_sync::{Entry, Group, Id, Kind, Progress, SecretKeys, from_hex, to_hex};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const STATE: &str = "device.json";
const LOCK: &str = "lock";

/// One text of a kind. Its author and number tell it from all others.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Item {
    pub device: String,
    pub number: u64,
    pub text: String,
}

/// A batch that the server may have or not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending {
    pub kind: u8,
    pub number: u64,
    pub previous: u64,
    pub item: Item,
    pub sealed: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub server: String,
    /// The device's secret. The browser keeps its keys in the Secure Enclave instead.
    pub secret: String,
    pub entries: Vec<String>,
    /// The position on the server up to which everything is applied.
    pub position: u64,
    /// `[kind, device, number]`
    pub progress: Vec<(u8, String, u64)>,
    /// The highest batch number seen of each device.
    pub last_batches: BTreeMap<String, u64>,
    pub items: BTreeMap<u8, Vec<Item>>,
    pub pending: Option<Pending>,
}

impl State {
    pub fn new(server: &Server, secret: &[u8; 32], entries: &[Entry]) -> Self {
        Self {
            server: server.url().to_owned(),
            secret: to_hex(secret),
            entries: entries
                .iter()
                .map(|entry| to_hex(&entry.to_bytes()))
                .collect(),
            ..Self::default()
        }
    }

    pub fn keys(&self) -> Result<SecretKeys> {
        let secret = from_hex(&self.secret).map(Zeroizing::new);
        let secret = secret.context("The secret of the device is damaged")?;
        let secret = secret
            .as_slice()
            .try_into()
            .context("The secret of the device is damaged")?;
        Ok(SecretKeys::from_device_secret(secret)?)
    }

    pub fn group(&self) -> Result<Group> {
        let entries: Vec<_> = self
            .entries
            .iter()
            .map(|entry| {
                Ok(Entry::from_bytes(
                    &from_hex(entry).context("Damaged entry")?,
                )?)
            })
            .collect::<Result<_>>()?;
        Ok(Group::replay(&entries)?)
    }

    pub fn progress(&self) -> Result<Progress> {
        self.progress
            .iter()
            .map(|(kind, device, number)| Ok(((kind_of(*kind)?, id_of(device)?), *number)))
            .collect()
    }

    pub fn set_progress(&mut self, progress: &Progress) {
        self.progress = progress
            .iter()
            .map(|((kind, device), number)| (kind as u8, to_hex(&device), number))
            .collect();
    }

    pub fn saw_batch(&mut self, device: &Id, number: u64) {
        let last = self.last_batches.entry(to_hex(device)).or_default();
        *last = number.max(*last);
    }

    pub fn last_batch(&self, device: &Id) -> u64 {
        let last = self.last_batches.get(&to_hex(device));
        last.copied().unwrap_or_default()
    }

    /// Adds what is new.
    pub fn add_items(&mut self, kind: Kind, items: Vec<Item>) {
        let known = self.items.entry(kind as u8).or_default();
        known.extend(items);
        known.sort();
        known.dedup();
    }
}

fn kind_of(number: u8) -> Result<Kind> {
    Kind::from_number(number).context("Unknown kind of data")
}

pub fn id_of(text: &str) -> Result<Id> {
    from_hex(text)
        .and_then(|id| id.try_into().ok())
        .context("The ID of a device has 32 hexadecimal digits")
}

/// The folder of a device. One program uses it at a time.
pub struct Folder {
    path: PathBuf,
    _lock: File,
}

impl Folder {
    pub fn open(path: &Path) -> Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .with_context(|| format!("Cannot create {}", path.display()))?;
        let lock = File::create(path.join(LOCK))
            .with_context(|| format!("Cannot write to {}", path.display()))?;
        lock.try_lock_exclusive()
            .context("Another program uses this device")?;
        Ok(Self {
            path: path.to_owned(),
            _lock: lock,
        })
    }

    pub fn ensure_new(&self) -> Result<()> {
        ensure!(
            !self.path.join(STATE).exists(),
            "This device is set up already: {}",
            self.path.display()
        );
        Ok(())
    }

    pub fn load(&self) -> Result<State> {
        let path = self.path.join(STATE);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{} is damaged", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                bail!("Set up this device first, with create, join or recover")
            }
            Err(error) => Err(error).with_context(|| format!("Cannot read {}", path.display())),
        }
    }

    /// Replaces the file in one step. Only the user can read it.
    pub fn save(&self, state: &State) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.path)?;
        serde_json::to_writer(&mut file, state)?;
        file.flush()?;
        file.as_file().sync_all()?;
        file.persist(self.path.join(STATE))
            .context("Cannot save the device")?;
        Ok(())
    }
}
