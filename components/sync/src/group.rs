//! The signed list of members. Every device and the server check all of it.

use crate::crypto::{self, TAG_LEN};
use crate::keys::{SIGNATURE_LEN, wrap_previous};
use crate::{Error, GroupKeys, Hash, Id, Member, Result, Role, SecretKeys, VERSION};
use minicbor::{Decode, Encode};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The most bytes of an entry.
pub const MAX_ENTRY: usize = 64 * 1024;
/// The most members at a time, with the recovery key.
pub const MAX_MEMBERS: usize = 64;

const ENTRY_LABEL: &[u8] = b"Stainless sync entry 1";

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
struct Removed {
    #[cbor(n(0), with = "minicbor::bytes")]
    member: Id,
    /// The number of its last batch that counts, or 0.
    #[n(1)]
    last_batch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
struct Wrapped {
    #[cbor(n(0), with = "minicbor::bytes")]
    member: Id,
    #[cbor(n(1), with = "minicbor::bytes")]
    key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
struct Content {
    #[n(0)]
    version: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    group: Id,
    #[n(2)]
    number: u64,
    #[cbor(n(3), with = "minicbor::bytes")]
    previous: Hash,
    #[cbor(n(4), with = "minicbor::bytes")]
    author: Id,
    #[n(5)]
    unix_seconds: u64,
    #[n(6)]
    added: Vec<Member>,
    #[n(7)]
    removed: Vec<Removed>,
    #[n(8)]
    epoch: u64,
    /// For the added members, or for all of them in a new epoch.
    #[n(9)]
    keys: Vec<Wrapped>,
    /// In a new epoch, the key of the one before. Otherwise empty.
    #[cbor(n(10), with = "minicbor::bytes")]
    previous_key: Vec<u8>,
}

/// An entry as it is stored and sent.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Entry {
    #[cbor(n(0), with = "minicbor::bytes")]
    content: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    signature: [u8; SIGNATURE_LEN],
    /// If the entry adds a recovery key, its signature too. Otherwise empty. Whoever joins with
    /// the recovery key knows from it that the server did not make up the group.
    #[cbor(n(2), with = "minicbor::bytes")]
    recovery_signature: Vec<u8>,
}

impl Entry {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENTRY {
            return Err(Error::TooLarge);
        }
        crypto::decode(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        crypto::encode(self)
    }

    fn message(content: &[u8]) -> Vec<u8> {
        [ENTRY_LABEL, content].concat()
    }

    /// Without the signatures, as several can be valid for the same content.
    fn hash(&self) -> Hash {
        crypto::sha256(&[ENTRY_LABEL, &self.content])
    }

    fn sign(content: &Content, author: &SecretKeys, recovery: Option<&SecretKeys>) -> Result<Self> {
        let content = crypto::encode(content);
        let message = Self::message(&content);
        Ok(Self {
            signature: author.sign(&message)?,
            recovery_signature: match recovery {
                Some(keys) => keys.sign(&message)?.to_vec(),
                None => Vec::new(),
            },
            content,
        })
    }
}

/// What an entry changes.
#[derive(Default)]
pub struct Change<'a> {
    pub add_devices: &'a [Member],
    /// Each with the number of its last batch that counts.
    pub remove_devices: &'a [(Id, u64)],
    /// Replaces the recovery key.
    pub new_recovery: Option<&'a SecretKeys>,
}

#[derive(Debug, Clone)]
struct MemberRecord {
    member: Member,
    added: u64,
    added_unix_seconds: u64,
    /// The entry that removed it, and its last batch.
    removed: Option<(u64, u64)>,
}

#[derive(Debug, Clone)]
pub(crate) struct Epoch {
    first_entry: u64,
    pub(crate) wrapped: BTreeMap<Id, Vec<u8>>,
    pub(crate) previous_key: Vec<u8>,
}

/// The checked list of members.
#[derive(Debug, Clone)]
pub struct Group {
    id: Id,
    hashes: Vec<Hash>,
    members: BTreeMap<Id, MemberRecord>,
    epochs: Vec<Epoch>,
}

impl Group {
    /// Makes a group with one device and the recovery key.
    pub fn create(
        device: &SecretKeys,
        recovery: &SecretKeys,
        unix_seconds: u64,
    ) -> Result<(Self, Entry)> {
        let id = crypto::random()?;
        let key = Zeroizing::new(crypto::random()?);
        let members = [device.member().clone(), recovery.member().clone()];
        let keys = wrap_for(&members, &id, 1, &key)?;
        let content = Content {
            version: VERSION,
            group: id,
            number: 0,
            previous: Hash::default(),
            author: device.id(),
            unix_seconds,
            added: members.into(),
            removed: Vec::new(),
            epoch: 1,
            keys,
            previous_key: Vec::new(),
        };
        let entry = Entry::sign(&content, device, Some(recovery))?;
        Ok((Self::from_first(&entry)?, entry))
    }

    /// Checks a whole list. Someone who joins must then check with [`Group::contains`] that it has
    /// the entry they know from the paired device, or with [`Group::is_member`] that their
    /// recovery key belongs to it.
    pub fn replay<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Result<Self> {
        let mut entries = entries.into_iter();
        let mut group = Self::from_first(entries.next().ok_or(Error::MissingEntries)?)?;
        for entry in entries {
            group.apply(entry)?;
        }
        Ok(group)
    }

    fn from_first(entry: &Entry) -> Result<Self> {
        let content: Content = crypto::decode_versioned(&entry.content)?;
        let mut group = Self {
            id: content.group,
            hashes: Vec::new(),
            members: BTreeMap::new(),
            epochs: Vec::new(),
        };
        group.apply(entry)?;
        Ok(group)
    }

    /// Adds the next entry, or changes nothing if it is not valid.
    pub fn apply(&mut self, entry: &Entry) -> Result<()> {
        let content: Content = crypto::decode_versioned(&entry.content)?;
        if content.group != self.id {
            return Err(Error::OtherGroup);
        }
        let number = self.hashes.len() as u64;
        if content.number < number {
            return Err(if self.contains(content.number, &entry.hash()) {
                Error::NotNext
            } else {
                Error::Forked
            });
        }
        if content.number > number {
            return Err(Error::MissingEntries);
        }
        if content.previous != self.hashes.last().copied().unwrap_or_default() {
            return Err(Error::Forked);
        }
        let mut next = self.clone();
        next.change(content, entry)?;
        next.hashes.push(entry.hash());
        *self = next;
        Ok(())
    }

    fn change(&mut self, content: Content, entry: &Entry) -> Result<()> {
        let first = content.number == 0;
        let message = Entry::message(&entry.content);

        // The author of the first entry is the device that it adds.
        let author = if first {
            content
                .added
                .iter()
                .find(|member| member.id() == content.author)
        } else {
            self.member(&content.author)
        }
        .ok_or(Error::NotAMember)?;
        author.verify(&message, &entry.signature)?;
        let by_recovery = author.role == Role::Recovery;
        let adds_device = content
            .added
            .iter()
            .any(|member| member.role == Role::Device);
        if by_recovery && !adds_device {
            return Err(Error::NotAllowed);
        }

        for removed in &content.removed {
            let record = self
                .members
                .get_mut(&removed.member)
                .ok_or(Error::NotAllowed)?;
            let recovery_sent = record.member.role == Role::Recovery && removed.last_batch != 0;
            if record.removed.is_some() || removed.member == content.author || recovery_sent {
                return Err(Error::NotAllowed);
            }
            record.removed = Some((content.number, removed.last_batch));
        }

        let mut added_recovery = None;
        for member in &content.added {
            member.validate()?;
            if member.role == Role::Recovery {
                added_recovery = Some(member);
            }
            let record = MemberRecord {
                member: member.clone(),
                added: content.number,
                added_unix_seconds: content.unix_seconds,
                removed: None,
            };
            // A removed member cannot come back with the same keys.
            if self.members.insert(member.id(), record).is_some() {
                return Err(Error::NotAllowed);
            }
        }
        match added_recovery {
            Some(member) => member.verify(&message, &entry.recovery_signature)?,
            None if !entry.recovery_signature.is_empty() => return Err(Error::Damaged),
            None => {}
        }
        if content.added.is_empty() && content.removed.is_empty() {
            return Err(Error::NotAllowed);
        }

        let recovery_keys = self
            .members()
            .filter(|(member, _)| member.role == Role::Recovery)
            .count();
        let members = self.members().count();
        if recovery_keys != 1 || !(2..=MAX_MEMBERS).contains(&members) {
            return Err(Error::NotAllowed);
        }
        self.change_epoch(content, first)
    }

    fn change_epoch(&mut self, content: Content, first: bool) -> Result<()> {
        // A new epoch exactly when someone is removed.
        let new = first || !content.removed.is_empty();
        let epoch = self.epoch() + u64::from(new);
        let previous_key_len = if new && !first { 32 + TAG_LEN } else { 0 };
        if content.epoch != epoch || content.previous_key.len() != previous_key_len {
            return Err(Error::NotAllowed);
        }

        let expected: Vec<Id> = if new {
            self.members().map(|(member, _)| member.id()).collect()
        } else {
            content.added.iter().map(Member::id).collect()
        };
        let count = content.keys.len();
        let wrapped: BTreeMap<_, _> = content
            .keys
            .into_iter()
            .map(|wrapped| (wrapped.member, wrapped.key))
            .collect();
        // A missing key would lock a member out without a word.
        if count != expected.len() || !expected.iter().all(|id| wrapped.contains_key(id)) {
            return Err(Error::NotAllowed);
        }
        if new {
            self.epochs.push(Epoch {
                first_entry: content.number,
                wrapped,
                previous_key: content.previous_key,
            });
        } else if let Some(epoch) = self.epochs.last_mut() {
            epoch.wrapped.extend(wrapped);
        }
        Ok(())
    }

    /// Makes the next entry. It counts once the server took it: then [`Group::apply`] it.
    pub fn next_entry(
        &self,
        author: &SecretKeys,
        keys: &GroupKeys,
        change: &Change,
        unix_seconds: u64,
    ) -> Result<Entry> {
        let mut added = change.add_devices.to_vec();
        let mut removed: Vec<_> = change
            .remove_devices
            .iter()
            .map(|&(member, last_batch)| Removed { member, last_batch })
            .collect();
        if let Some(recovery) = change.new_recovery {
            added.push(recovery.member().clone());
            removed.extend(
                self.members()
                    .filter(|(member, _)| member.role == Role::Recovery)
                    .map(|(member, _)| Removed {
                        member: member.id(),
                        last_batch: 0,
                    }),
            );
        }

        let current = keys.get(self.epoch())?;
        let (epoch, wrapped, previous_key) = if removed.is_empty() {
            let epoch = self.epoch();
            (
                epoch,
                wrap_for(&added, &self.id, epoch, current)?,
                Vec::new(),
            )
        } else {
            let epoch = self.epoch() + 1;
            let key = Zeroizing::new(crypto::random()?);
            let members: Vec<_> = self
                .members()
                .map(|(member, _)| member)
                .filter(|member| !removed.iter().any(|removed| removed.member == member.id()))
                .chain(&added)
                .cloned()
                .collect();
            let previous_key = wrap_previous(&self.id, epoch, &key, current)?;
            (
                epoch,
                wrap_for(&members, &self.id, epoch, &key)?,
                previous_key,
            )
        };
        let content = Content {
            version: VERSION,
            group: self.id,
            number: self.hashes.len() as u64,
            previous: self.hashes.last().copied().unwrap_or_default(),
            author: author.id(),
            unix_seconds,
            added,
            removed,
            epoch,
            keys: wrapped,
            previous_key,
        };
        let entry = Entry::sign(&content, author, change.new_recovery)?;
        self.clone().apply(&entry)?;
        Ok(entry)
    }

    pub fn id(&self) -> &Id {
        &self.id
    }

    /// The number and hash of the last entry.
    pub fn head(&self) -> (u64, Hash) {
        let number = self.hashes.len().saturating_sub(1);
        (
            number as u64,
            self.hashes.get(number).copied().unwrap_or_default(),
        )
    }

    pub fn contains(&self, number: u64, hash: &Hash) -> bool {
        usize::try_from(number).is_ok_and(|number| self.hashes.get(number) == Some(hash))
    }

    /// The epoch of the last entry. The first one is 1.
    pub fn epoch(&self) -> u64 {
        self.epochs.len() as u64
    }

    /// The current members, and when each was added.
    pub fn members(&self) -> impl Iterator<Item = (&Member, u64)> {
        self.members
            .values()
            .filter(|record| record.removed.is_none())
            .map(|record| (&record.member, record.added_unix_seconds))
    }

    /// The removed members, each with its last batch that counts.
    pub fn removed(&self) -> impl Iterator<Item = (&Id, u64)> {
        self.members
            .iter()
            .filter_map(|(id, record)| Some((id, record.removed?.1)))
    }

    pub fn is_member(&self, id: &Id) -> bool {
        self.member(id).is_some()
    }

    pub(crate) fn member(&self, id: &Id) -> Option<&Member> {
        self.members
            .get(id)
            .filter(|record| record.removed.is_none())
            .map(|record| &record.member)
    }

    pub(crate) fn member_ever(&self, id: &Id) -> Option<&Member> {
        self.members.get(id).map(|record| &record.member)
    }

    /// The number of the entry that removed it.
    pub fn removed_at(&self, id: &Id) -> Option<u64> {
        self.members.get(id)?.removed.map(|(removed, _)| removed)
    }

    /// The device, if it belonged to the group at that entry. For a removed one, its last batch
    /// that counts as well.
    pub(crate) fn device_at(&self, id: &Id, entry: u64) -> Result<(&Member, Option<u64>)> {
        self.members
            .get(id)
            .filter(|record| record.member.role == Role::Device && record.added <= entry)
            .filter(|record| record.removed.is_none_or(|(removed, _)| entry < removed))
            .map(|record| {
                (
                    &record.member,
                    record.removed.map(|(_, last_batch)| last_batch),
                )
            })
            .ok_or(Error::NotAMember)
    }

    /// Any device that ever belonged to the group. For a removed one, its last batch that counts.
    pub(crate) fn last_batch(&self, id: &Id) -> Result<Option<u64>> {
        let entry = self.members.get(id).map_or(0, |record| record.added);
        self.device_at(id, entry).map(|(_, last_batch)| last_batch)
    }

    pub(crate) fn epoch_at(&self, entry: u64) -> u64 {
        self.epochs
            .partition_point(|epoch| epoch.first_entry <= entry) as u64
    }

    pub(crate) fn epochs(&self) -> impl DoubleEndedIterator<Item = (u64, &Epoch)> {
        (1..).zip(&self.epochs).collect::<Vec<_>>().into_iter()
    }

    pub(crate) fn epoch_record(&self, number: u64) -> Option<&Epoch> {
        self.epochs
            .get(usize::try_from(number).ok()?.checked_sub(1)?)
    }
}

fn wrap_for(
    members: &[Member],
    group: &Id,
    epoch: u64,
    key: &Zeroizing<[u8; 32]>,
) -> Result<Vec<Wrapped>> {
    members
        .iter()
        .map(|member| {
            Ok(Wrapped {
                member: member.id(),
                key: member.wrap(group, epoch, key)?,
            })
        })
        .collect()
}
