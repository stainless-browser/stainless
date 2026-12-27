//! The Keychain keys of a profile's cookies and saved passwords, for encrypted backups. The
//! browser keeps the list of a profile's keys in `RECORD`; see docs/profile-isolation.md.

use crate::files;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use stainless_audit::Keychain;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

const RECORD: &str = "Stainless Safe Storage Key";
const MAX_RECORD_BYTES: u64 = 4096;
const SERVICE: &str = "Stainless Safe Storage";
const SHARED_ACCOUNT: &str = "Stainless";
/// The ID that stands for the item that older profiles share.
const LEGACY: &str = "legacy";
const MAX_ROTATED: usize = 8;
/// macOS may ask for the password of the login Keychain.
const TIMEOUT: Duration = Duration::from_secs(5 * 60);

pub fn keychain(home: &Path) -> Keychain {
    Keychain::for_service(home, SERVICE, TIMEOUT)
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    key_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rotated: Vec<String>,
}

impl Record {
    /// A profile that was last used before there were records has the shared key.
    fn read(data: &Path) -> Result<Self> {
        let path = data.join(RECORD);
        let record = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => Self {
                version: 1,
                key_id: LEGACY.into(),
                rotated: Vec::new(),
            },
            _ => files::read_json(&path, MAX_RECORD_BYTES)?,
        };
        ensure!(
            record.version == if record.rotated.is_empty() { 1 } else { 2 }
                && record.rotated.len() <= MAX_ROTATED
                && (record.key_id == LEGACY || is_id(&record.key_id))
                && record.rotated.iter().all(|id| is_id(id)),
            "The profile's list of Keychain keys is damaged"
        );
        Ok(record)
    }

    fn ids(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.key_id).chain(&self.rotated)
    }
}

fn is_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn account(id: &str) -> String {
    if id == LEGACY {
        SHARED_ACCOUNT.into()
    } else {
        format!("{SHARED_ACCOUNT} {id}")
    }
}

/// One key of a profile. Without its value the backup does not contain it.
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Key {
    id: String,
    value: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Key({}, {})", self.id, self.is_included())
    }
}

impl Key {
    pub(crate) fn is_included(&self) -> bool {
        self.value.is_some()
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (self.id == LEGACY || is_id(&self.id))
                && self.value.as_ref().is_none_or(|value| {
                    (1..=64).contains(&value.len())
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
                }),
            "The backup has a damaged Keychain key"
        );
        Ok(())
    }
}

/// The keys of a profile, with their values if there is a Keychain to read them from.
pub(crate) fn collect(data: &Path, keychain: Option<&Keychain>) -> Result<Vec<Key>> {
    Record::read(data)?
        .ids()
        .map(|id| {
            Ok(Key {
                id: id.clone(),
                value: keychain
                    .map(|keychain| keychain.read(&account(id)))
                    .transpose()
                    .context("Allow it when macOS asks, or leave the keys out of the backup")?
                    .flatten(),
            })
        })
        .collect()
}

/// Adds the keys of a restored profile to the Keychain. Items that exist stay as they are.
pub(crate) fn restore(data: &Path, keys: &[Key], keychain: &Keychain, trusted: &str) -> Result<()> {
    let mut record = Record::read(data)?;
    ensure!(
        record.ids().eq(keys.iter().map(|key| &key.id)),
        "The backup's Keychain keys do not belong to its profile"
    );
    for key in keys {
        let Some(value) = &key.value else { continue };
        if key.id == LEGACY {
            // This Mac may have a shared item with another key. The browser recognizes values
            // of a profile's first key by its place in the record, not by its ID.
            record.key_id = crate::age::random::<16>()?
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            keychain.add(&account(&record.key_id), value, trusted)?;
            files::write_json_limited(&data.join(RECORD), &record, MAX_RECORD_BYTES)?;
        } else if !keychain.contains(&account(&key.id))? {
            keychain.add(&account(&key.id), value, trusted)?;
        }
    }
    Ok(())
}
