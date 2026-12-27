//! Encrypted batches of changes, and snapshots that replace them.

use crate::crypto::{self, Key, TAG_LEN};
use crate::keys::SIGNATURE_LEN;
use crate::{Error, Group, GroupKeys, Hash, Id, Result, SecretKeys, VERSION};
use minicbor::{Decode, Encode};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The most bytes of a batch and of a snapshot, before encryption.
pub const MAX_BATCH: usize = 1024 * 1024;
pub const MAX_SNAPSHOT: usize = 32 * 1024 * 1024;
/// More than the header, signature and padding add.
const MAX_EXTRA: usize = 64 * 1024;
const MIN_PADDED: usize = 512;
const PADDING_MARK: u8 = 0x80;

const DATA_LABEL: &[u8] = b"Stainless sync data 1";
const NAME_LABEL: &[u8] = b"Stainless sync name 1";
const KEY_LABEL: &[u8] = b"Stainless sync batch key 1";
const KIND_LABEL: &[u8] = b"Stainless sync kind 1";

pub type KindName = [u8; 8];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    /// The names of the devices.
    Devices = 1,
    Bookmarks = 2,
    Settings = 3,
    Vault = 4,
}

impl Kind {
    const ALL: [Self; 4] = [Self::Devices, Self::Bookmarks, Self::Settings, Self::Vault];

    pub fn from_number(number: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|&kind| kind as u8 == number)
    }

    fn key(self, group: &Id, epoch: &Key) -> Key {
        crypto::hkdf(epoch.as_slice(), group, &[KIND_LABEL, &[self as u8]])
    }

    /// What the server sees instead of the kind. It differs for each group, and stays the same in
    /// new epochs, so that the server knows what a snapshot replaces.
    fn name(self, group: &Id, keys: &GroupKeys) -> Result<KindName> {
        let hash = crypto::hkdf(keys.get(1)?.as_slice(), group, &[NAME_LABEL, &[self as u8]]);
        let mut name = KindName::default();
        name.copy_from_slice(&hash[..8]);
        Ok(name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
struct Cover {
    #[cbor(n(0), with = "minicbor::bytes")]
    device: Id,
    #[n(1)]
    number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
struct Header {
    #[n(0)]
    version: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    group: Id,
    #[cbor(n(2), with = "minicbor::bytes")]
    author: Id,
    /// The last entry of the list of members that the author knows.
    #[n(3)]
    entry: u64,
    #[cbor(n(4), with = "minicbor::bytes")]
    entry_hash: Hash,
    #[n(5)]
    epoch: u64,
    #[cbor(n(6), with = "minicbor::bytes")]
    kind: KindName,
    /// Counts all batches of the author from 1. 0 for a snapshot.
    #[n(7)]
    number: u64,
    /// The author's batch of the same kind before this one, or 0.
    #[n(8)]
    previous: u64,
    /// For a snapshot, the last batch of each device that is in it.
    #[n(9)]
    covers: Vec<Cover>,
    #[cbor(n(10), with = "minicbor::bytes")]
    salt: [u8; 32],
}

/// Where a batch or snapshot belongs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Position {
    Batch {
        /// Counts all batches of the author from 1.
        number: u64,
        /// The author's batch of the same kind before this one, or 0.
        previous: u64,
    },
    /// The last batch of each device that is in the snapshot.
    Snapshot(BTreeMap<Id, u64>),
}

/// A batch or snapshot as it is stored and sent.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Sealed {
    #[cbor(n(0), with = "minicbor::bytes")]
    header: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    ciphertext: Vec<u8>,
    #[cbor(n(2), with = "minicbor::bytes")]
    signature: [u8; SIGNATURE_LEN],
}

impl Sealed {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > padded_len(MAX_SNAPSHOT) + MAX_EXTRA {
            return Err(Error::TooLarge);
        }
        crypto::decode(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        crypto::encode(self)
    }

    /// Encrypts for the current epoch.
    pub fn new(
        group: &Group,
        keys: &GroupKeys,
        author: &SecretKeys,
        kind: Kind,
        position: &Position,
        data: &[u8],
    ) -> Result<Self> {
        let limit = match position {
            Position::Batch { .. } => MAX_BATCH,
            Position::Snapshot(_) => MAX_SNAPSHOT,
        };
        if data.len() > limit {
            return Err(Error::TooLarge);
        }
        let (number, previous, covers) = match position {
            Position::Batch { number, previous } => (*number, *previous, Vec::new()),
            Position::Snapshot(covers) => {
                let covers = covers
                    .iter()
                    .map(|(&device, &number)| Cover { device, number })
                    .collect();
                (0, 0, covers)
            }
        };
        let salt = crypto::random()?;
        let epoch = keys.get(group.epoch())?;
        let (entry, entry_hash) = group.head();
        let header = crypto::encode(&Header {
            version: VERSION,
            group: *group.id(),
            author: author.id(),
            entry,
            entry_hash,
            epoch: group.epoch(),
            kind: kind.name(group.id(), keys)?,
            number,
            previous,
            covers,
            salt,
        });
        let key = batch_key(&kind.key(group.id(), epoch), &salt);
        let ciphertext = crypto::encrypt(&key, &header, pad(data))?;
        let signature = author.sign(&message(&header, &ciphertext))?;
        let sealed = Self {
            header,
            ciphertext,
            signature,
        };
        sealed.check(group)?;
        Ok(sealed)
    }

    /// Checks everything that needs no key. The server does this too.
    pub fn check(&self, group: &Group) -> Result<Checked<'_>> {
        let header: Header = crypto::decode_versioned(&self.header)?;
        if header.group != *group.id() {
            return Err(Error::OtherGroup);
        }
        if header.entry > group.head().0 {
            return Err(Error::MissingEntries);
        }
        if !group.contains(header.entry, &header.entry_hash) {
            return Err(Error::Forked);
        }
        let (author, last_batch) = group.device_at(&header.author, header.entry)?;
        author.verify(&message(&self.header, &self.ciphertext), &self.signature)?;
        if header.epoch != group.epoch_at(header.entry) {
            return Err(Error::Damaged);
        }

        let (position, limit) = if header.number == 0 {
            // A removed device could make up a snapshot, and nobody else would have confirmed it.
            if last_batch.is_some() {
                return Err(Error::NotAMember);
            }
            (
                Position::Snapshot(check_covers(&header, group)?),
                MAX_SNAPSHOT,
            )
        } else {
            if last_batch.is_some_and(|last_batch| header.number > last_batch) {
                return Err(Error::NotAMember);
            }
            if header.previous >= header.number || !header.covers.is_empty() {
                return Err(Error::Damaged);
            }
            let (number, previous) = (header.number, header.previous);
            (Position::Batch { number, previous }, MAX_BATCH)
        };
        if self.ciphertext.len() > padded_len(limit) + TAG_LEN {
            return Err(Error::TooLarge);
        }
        Ok(Checked {
            sealed: self,
            header,
            position,
        })
    }
}

fn check_covers(header: &Header, group: &Group) -> Result<BTreeMap<Id, u64>> {
    if header.previous != 0
        || header.covers.is_empty()
        || !header.covers.is_sorted_by(|a, b| a.device < b.device)
    {
        return Err(Error::Damaged);
    }
    for cover in &header.covers {
        let last_batch = group.last_batch(&cover.device)?;
        if cover.number == 0 || last_batch.is_some_and(|last_batch| cover.number > last_batch) {
            return Err(Error::Damaged);
        }
    }
    let covers = header.covers.iter();
    Ok(covers.map(|cover| (cover.device, cover.number)).collect())
}

/// Hashes first, so that whoever holds the key signs a few bytes only.
fn message(header: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let hashes = [crypto::sha256(&[header]), crypto::sha256(&[ciphertext])];
    [DATA_LABEL, &hashes[0], &hashes[1]].concat()
}

fn batch_key(kind: &Key, salt: &[u8; 32]) -> Key {
    crypto::hkdf(kind.as_slice(), salt, &[KEY_LABEL])
}

/// The size with padding: at least 512 bytes, then Padmé, which adds at most 12%.
fn padded_len(length: usize) -> usize {
    let length = (length + 1).max(MIN_PADDED);
    let exponent = length.ilog2();
    let mask = (1 << (exponent - (exponent.ilog2() + 1))) - 1;
    (length + mask) & !mask
}

fn pad(data: &[u8]) -> Vec<u8> {
    let length = padded_len(data.len());
    // Room for the tag, so that no copy of the plaintext is left behind.
    let mut padded = Vec::with_capacity(length + TAG_LEN);
    padded.extend_from_slice(data);
    padded.push(PADDING_MARK);
    padded.resize(length, 0);
    padded
}

/// A batch or snapshot of a member, with the right place in the list of members.
#[derive(Debug)]
pub struct Checked<'a> {
    sealed: &'a Sealed,
    header: Header,
    position: Position,
}

/// The content, and where it belongs.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened {
    pub author: Id,
    pub position: Position,
    /// Nothing if a newer version of Stainless made it for a kind that this one does not know.
    pub content: Option<(Kind, Zeroizing<Vec<u8>>)>,
}

impl Checked<'_> {
    pub fn author(&self) -> &Id {
        &self.header.author
    }

    pub fn epoch(&self) -> u64 {
        self.header.epoch
    }

    /// Tells the kinds of a group apart, and nothing else.
    pub fn kind_name(&self) -> &KindName {
        &self.header.kind
    }

    pub fn position(&self) -> &Position {
        &self.position
    }

    pub fn open(&self, keys: &GroupKeys) -> Result<Opened> {
        let header = &self.header;
        let epoch = keys.get(header.epoch)?;
        let mut kind = None;
        for known in Kind::ALL {
            if known.name(&header.group, keys)? == header.kind {
                kind = Some(known);
            }
        }
        let content = match kind {
            Some(kind) => {
                let key = batch_key(&kind.key(&header.group, epoch), &header.salt);
                let mut data = crypto::decrypt(&key, &self.sealed.header, &self.sealed.ciphertext)?;
                let end = data
                    .iter()
                    .rposition(|&byte| byte != 0)
                    .filter(|&end| data[end] == PADDING_MARK && padded_len(end) == data.len())
                    .ok_or(Error::Damaged)?;
                data.truncate(end);
                Some((kind, data))
            }
            None => None,
        };
        Ok(Opened {
            author: header.author,
            position: self.position.clone(),
            content,
        })
    }
}

/// The last batch of each kind that this device applied, for each device.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Progress(BTreeMap<(Kind, Id), u64>);

impl Progress {
    /// Whether to apply it. False if everything in it was applied before.
    pub fn is_new(&self, opened: &Opened) -> Result<bool> {
        let Some((kind, _)) = &opened.content else {
            return Ok(false);
        };
        match &opened.position {
            Position::Batch { number, previous } => {
                let applied = self.applied(*kind, &opened.author);
                if *number <= applied {
                    Ok(false)
                } else if *previous == applied {
                    Ok(true)
                } else if *previous > applied {
                    Err(Error::MissingBatches)
                } else {
                    // It denies a batch that this device has.
                    Err(Error::Damaged)
                }
            }
            Position::Snapshot(covers) => Ok(covers
                .iter()
                .any(|(device, &number)| number > self.applied(*kind, device))),
        }
    }

    /// Call it once the changes are stored.
    pub fn advance(&mut self, opened: &Opened) {
        let Some((kind, _)) = &opened.content else {
            return;
        };
        let mut advance = |device: Id, number: u64| {
            let applied = self.0.entry((*kind, device)).or_default();
            *applied = number.max(*applied);
        };
        match &opened.position {
            Position::Batch { number, .. } => advance(opened.author, *number),
            Position::Snapshot(covers) => {
                for (&device, &number) in covers {
                    advance(device, number);
                }
            }
        }
    }

    /// To store it, and with `collect()` to read it again.
    pub fn iter(&self) -> impl Iterator<Item = ((Kind, Id), u64)> {
        self.0.iter().map(|(&key, &number)| (key, number))
    }

    pub fn applied(&self, kind: Kind, device: &Id) -> u64 {
        self.0.get(&(kind, *device)).copied().unwrap_or_default()
    }
}

impl FromIterator<((Kind, Id), u64)> for Progress {
    fn from_iter<T: IntoIterator<Item = ((Kind, Id), u64)>>(items: T) -> Self {
        Self(items.into_iter().collect())
    }
}
