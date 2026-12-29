use crate::Limits;
use crate::database::{Database, Queries, Transaction, values};
use anyhow::{Context, Result};
use aws_lc_rs::{digest, rand};
use stainless_sync::{
    Authorization, Entry, Error, Group, Id, Page, Position, Request, Role, Sealed, StoredBatch,
    to_hex,
};
use std::collections::HashMap;
use std::path::Path;

const INVITATION_SECONDS: u64 = 7 * 24 * 60 * 60;
/// Checked lists of members in memory. The database has them all.
const MAX_CACHED_GROUPS: usize = 1000;
const MAX_SHOWN_GROUPS: usize = 200;
/// The storage of the group `groups.id`.
const USED: &str =
    "((SELECT coalesce(sum(length(data)), 0) FROM batches WHERE group_id = groups.id)
     + (SELECT coalesce(sum(length(data)), 0) FROM snapshots WHERE group_id = groups.id))";

/// Why the server did not do something.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error(transparent)]
    Invalid(#[from] Error),
    #[error("The invitation is wrong, used or too old")]
    Invitation,
    #[error("The group exists")]
    Exists,
    #[error("The server has newer data. Fetch it first")]
    Outdated,
    #[error("Not found")]
    NotFound,
    #[error("The administrator of this server has blocked this device")]
    Blocked,
    #[error("The group has as many devices as this server allows")]
    TooManyDevices,
    #[error("Too many requests. Try again in a minute")]
    TooManyRequests,
    #[error("The storage of the group is full")]
    Full,
    #[error("The server has an internal error")]
    Internal(#[from] anyhow::Error),
}

type Answer<T> = std::result::Result<T, Refusal>;

/// What the server knows about its groups, for the administrator.
#[derive(Debug, Default)]
pub struct Overview {
    /// Of the database.
    pub bytes: u64,
    /// Whether it is a file that the server can copy.
    pub is_file: bool,
    pub invitations: Vec<Invitation>,
    pub group_count: u64,
    /// Those that use the most storage first, and not more than `MAX_SHOWN_GROUPS`.
    pub groups: Vec<StoredGroup>,
}

#[derive(Debug)]
pub struct Invitation {
    pub hash: Vec<u8>,
    pub expires: u64,
}

#[derive(Debug)]
pub struct StoredGroup {
    pub id: Id,
    pub bytes: u64,
    pub devices: Vec<StoredDevice>,
}

#[derive(Debug)]
pub struct StoredDevice {
    pub id: Id,
    pub blocked: bool,
}

pub struct Store {
    database: Database,
    groups: HashMap<Id, Group>,
}

impl Store {
    /// Uses a file, or a PostgreSQL database if the address starts with `postgres://`.
    pub fn connect(address: &str) -> Result<Self> {
        if is_postgres(address) {
            Ok(Self::new(Database::connect(address)?))
        } else {
            Self::open(Path::new(address))
        }
    }

    pub fn open(path: &Path) -> Result<Self> {
        Database::open_file(path)
            .map(Self::new)
            .with_context(|| format!("Cannot use the database {}", path.display()))
    }

    fn new(database: Database) -> Self {
        Self {
            database,
            groups: HashMap::new(),
        }
    }

    /// Fails if another server uses the database.
    pub fn lock_for_server(&mut self) -> Result<()> {
        self.database.lock_for_server()
    }

    /// Connects to the database again if necessary.
    pub fn reconnect(&mut self) -> Result<()> {
        if self.database.reconnect()? {
            self.groups.clear();
        }
        Ok(())
    }

    /// Makes an invitation. Only its hash is stored.
    pub fn invite(&mut self, now: u64) -> Result<String> {
        let mut code = [0_u8; 16];
        rand::fill(&mut code)
            .ok()
            .context("No random numbers are available")?;
        let code = to_hex(&code);
        self.database.execute(
            "DELETE FROM invitations WHERE expires <= ?1",
            values![number(now)?],
        )?;
        self.database.execute(
            "INSERT INTO invitations (hash, expires) VALUES (?1, ?2)",
            values![&hash(&code), number(now + INVITATION_SECONDS)?],
        )?;
        Ok(code)
    }

    pub fn is_invited(&mut self, invitation: &str, now: u64) -> Answer<()> {
        self.database
            .row(
                "SELECT expires FROM invitations WHERE hash = ?1 AND expires > ?2",
                values![&hash(invitation), number(now)?],
            )?
            .map(|_| ())
            .ok_or(Refusal::Invitation)
    }

    /// Stores the first entry of a list of members.
    pub fn create(
        &mut self,
        invitation: &str,
        bytes: &[u8],
        limits: &Limits,
        now: u64,
    ) -> Answer<()> {
        self.is_invited(invitation, now)?;
        let group = Group::replay([&Entry::from_bytes(bytes)?])?;
        check_devices(&group, limits)?;
        let mut transaction = self.database.transaction()?;
        transaction.execute(
            "DELETE FROM invitations WHERE hash = ?1",
            values![&hash(invitation)],
        )?;
        let added = transaction.execute(
            "INSERT INTO groups (id) VALUES (?1) ON CONFLICT DO NOTHING",
            values![group.id()],
        )?;
        if added == 0 {
            return Err(Refusal::Exists);
        }
        store_entry(&mut transaction, &group, bytes)?;
        transaction.commit()?;
        self.cache(group);
        Ok(())
    }

    /// The group of a member, whose list the server has checked before.
    pub fn group_of(&mut self, member: &Id) -> Answer<Id> {
        self.find_group(
            member,
            "SELECT group_id, blocked FROM members WHERE id = ?1 AND removed = 0",
        )
    }

    fn find_group(&mut self, member: &Id, query: &str) -> Answer<Id> {
        let mut found = self
            .database
            .row(query, values![member])?
            .ok_or(Refusal::Invalid(Error::NotAMember))?;
        if found.number(1)? != 0 {
            return Err(Refusal::Blocked);
        }
        Ok(found.array(0)?)
    }

    /// The group of a member, or of one that was removed, with the entry that did it.
    pub fn group_ever_of(&mut self, member: &Id) -> Answer<(Id, Option<u64>)> {
        let id = self.find_group(
            member,
            "SELECT group_id, blocked FROM members WHERE id = ?1",
        )?;
        let removed = self.group(&id)?.removed_at(member);
        Ok((id, removed))
    }

    pub fn authorize(
        &mut self,
        group: &Id,
        authorization: &Authorization,
        request: &Request,
        now: u64,
        even_removed: bool,
    ) -> Answer<()> {
        let group = self.group(group)?;
        Ok(if even_removed {
            authorization.check_even_removed(group, request, now)
        } else {
            authorization.check(group, request, now)
        }?)
    }

    fn group(&mut self, id: &Id) -> Answer<&Group> {
        if !self.groups.contains_key(id) {
            let entries: Vec<_> = self
                .entries(id, 0)?
                .iter()
                .map(|bytes| Entry::from_bytes(bytes))
                .collect::<std::result::Result<_, _>>()?;
            self.cache(Group::replay(&entries)?);
        }
        self.groups.get(id).ok_or(Refusal::NotFound)
    }

    fn cache(&mut self, group: Group) {
        if self.groups.len() >= MAX_CACHED_GROUPS {
            self.groups.clear();
        }
        self.groups.insert(*group.id(), group);
    }

    pub fn entries(&mut self, group: &Id, from: u64) -> Answer<Vec<Vec<u8>>> {
        let rows = self.database.query(
            "SELECT data FROM entries WHERE group_id = ?1 AND number >= ?2 ORDER BY number",
            values![group, number(from)?],
        )?;
        Ok(rows
            .into_iter()
            .map(|mut row| row.bytes(0))
            .collect::<Result<_>>()?)
    }

    /// Whether there are more than `known`.
    pub fn has_entries(&mut self, group: &Id, known: u64) -> Answer<bool> {
        let found = self.database.row(
            "SELECT number FROM entries WHERE group_id = ?1 AND number >= ?2 LIMIT 1",
            values![group, number(known)?],
        )?;
        Ok(found.is_some())
    }

    pub fn add_entry(&mut self, id: &Id, bytes: &[u8], limits: &Limits) -> Answer<()> {
        let entry = Entry::from_bytes(bytes)?;
        let mut group = self.group(id)?.clone();
        match group.apply(&entry) {
            Ok(()) => {}
            // Another device was faster, or this one did not get the answer to its last try.
            Err(Error::NotNext) => return Ok(()),
            Err(Error::Forked | Error::MissingEntries) => return Err(Refusal::Outdated),
            Err(error) => return Err(error.into()),
        }
        check_devices(&group, limits)?;
        if group.head().0 >= limits.entries {
            return Err(Refusal::Full);
        }
        let mut transaction = self.database.transaction()?;
        store_entry(&mut transaction, &group, bytes)?;
        for (member, last_batch) in group.removed() {
            transaction.execute(
                "UPDATE members SET removed = 1 WHERE id = ?1",
                values![member],
            )?;
            transaction.execute(
                "DELETE FROM batches WHERE group_id = ?1 AND author = ?2 AND number > ?3",
                values![id, member, number(last_batch)?],
            )?;
            // Otherwise no later snapshot could have as much as the one that is stored.
            transaction.execute(
                "UPDATE covers SET number = ?3
                 WHERE group_id = ?1 AND device = ?2 AND number > ?3",
                values![id, member, number(last_batch)?],
            )?;
        }
        transaction.commit()?;
        self.cache(group);
        Ok(())
    }

    /// Stores a batch and returns its position, also if it was stored before.
    pub fn add_batch(
        &mut self,
        id: &Id,
        member: &Id,
        bytes: &[u8],
        limits: &Limits,
    ) -> Answer<u64> {
        let sealed = Sealed::from_bytes(bytes)?;
        let group = self.group(id)?;
        let checked = sealed.check(group)?;
        let Position::Batch { number: batch, .. } = *checked.position() else {
            return Err(Error::Damaged.into());
        };
        let current = checked.epoch() == group.epoch();
        if checked.author() != member {
            return Err(Error::NotAMember.into());
        }
        let mut transaction = self.database.transaction()?;
        let stored = transaction.row(
            "SELECT position, data FROM batches
             WHERE group_id = ?1 AND author = ?2 AND number = ?3",
            values![id, member, number(batch)?],
        )?;
        if let Some(mut stored) = stored
            && stored.bytes(1)? == bytes
        {
            return Ok(unsigned(stored.number(0)?)?);
        }
        let last = transaction.number(
            "SELECT last_batch FROM members WHERE id = ?1",
            values![member],
        )?;
        if !current || Some(batch) != unsigned(last)?.checked_add(1) {
            return Err(Refusal::Outdated);
        }
        let position = transaction.number(
            "UPDATE groups SET last_position = last_position + 1 WHERE id = ?1
             RETURNING last_position",
            values![id],
        )?;
        transaction.execute(
            "INSERT INTO batches (group_id, position, author, number, kind, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            values![
                id,
                position,
                member,
                number(batch)?,
                checked.kind_name(),
                bytes
            ],
        )?;
        transaction.execute(
            "UPDATE members SET last_batch = ?2 WHERE id = ?1",
            values![member, number(batch)?],
        )?;
        check_storage(&mut transaction, id, limits)?;
        transaction.commit()?;
        Ok(unsigned(position)?)
    }

    /// Batches after a position, and the snapshots that someone at that position needs first.
    pub fn page(&mut self, id: &Id, after: u64, limits: &Limits) -> Answer<Page> {
        let after = number(after)?;
        let mut page = Page::default();
        for mut row in self.database.query(
            "SELECT id FROM snapshots WHERE group_id = ?1 AND replaces_to > ?2 ORDER BY id",
            values![id, after],
        )? {
            page.snapshots.push(unsigned(row.number(0)?)?);
        }

        // Reads only the batches that fit.
        let mut size = 0;
        let mut last = after;
        for (index, mut row) in self
            .database
            .query(
                "SELECT position, CAST(length(data) AS BIGINT) FROM batches
                 WHERE group_id = ?1 AND position > ?2 ORDER BY position",
                values![id, after],
            )?
            .into_iter()
            .enumerate()
        {
            size += usize::try_from(row.number(1)?).context("The database is damaged")?;
            if size > limits.page_bytes && index > 0 {
                page.more = 1;
                break;
            }
            last = row.number(0)?;
        }
        for mut row in self.database.query(
            "SELECT position, data FROM batches
             WHERE group_id = ?1 AND position > ?2 AND position <= ?3 ORDER BY position",
            values![id, after, last],
        )? {
            let position = unsigned(row.number(0)?)?;
            let sealed = row.bytes(1)?;
            page.batches.push(StoredBatch { position, sealed });
            page.position = position;
        }
        if page.more == 0 {
            page.position = unsigned(self.database.number(
                "SELECT last_position FROM groups WHERE id = ?1",
                values![id],
            )?)?;
        }
        Ok(page)
    }

    pub fn snapshot(&mut self, id: &Id, snapshot: u64) -> Answer<Vec<u8>> {
        let mut found = self
            .database
            .row(
                "SELECT data FROM snapshots WHERE group_id = ?1 AND id = ?2",
                values![id, number(snapshot)?],
            )?
            .ok_or(Refusal::NotFound)?;
        Ok(found.bytes(0)?)
    }

    /// Stores a snapshot, and deletes the batches and the older snapshot that it replaces.
    pub fn add_snapshot(
        &mut self,
        id: &Id,
        member: &Id,
        bytes: &[u8],
        limits: &Limits,
    ) -> Answer<()> {
        let sealed = Sealed::from_bytes(bytes)?;
        let group = self.group(id)?;
        let checked = sealed.check(group)?;
        let Position::Snapshot(covers) = checked.position() else {
            return Err(Error::Damaged.into());
        };
        if checked.author() != member {
            return Err(Error::NotAMember.into());
        }
        if checked.epoch() != group.epoch() {
            return Err(Refusal::Outdated);
        }
        let kind = checked.kind_name();
        let mut transaction = self.database.transaction()?;

        // It must have everything that the one before had, or that would be lost.
        for mut row in transaction.query(
            "SELECT device, number FROM covers WHERE group_id = ?1 AND kind = ?2",
            values![id, kind],
        )? {
            let covered = covers.get(&row.array(0)?).copied().unwrap_or_default();
            if covered < unsigned(row.number(1)?)? {
                return Err(Refusal::Outdated);
            }
        }
        let mut replaces_to = transaction
            .row(
                "SELECT replaces_to FROM snapshots WHERE group_id = ?1 AND kind = ?2",
                values![id, kind],
            )?
            .map_or(Ok(0), |mut row| row.number(0))?;
        for (device, &covered) in covers {
            let last = transaction.number(
                "SELECT last_batch FROM members WHERE id = ?1 AND group_id = ?2",
                values![device, id],
            )?;
            if covered > unsigned(last)? {
                return Err(Error::MissingBatches.into());
            }
            let covered = number(covered)?;
            let position = transaction.number(
                "SELECT coalesce(max(position), 0) FROM batches
                 WHERE group_id = ?1 AND kind = ?2 AND author = ?3 AND number <= ?4",
                values![id, kind, device, covered],
            )?;
            replaces_to = replaces_to.max(position);
            transaction.execute(
                "DELETE FROM batches
                 WHERE group_id = ?1 AND kind = ?2 AND author = ?3 AND number <= ?4",
                values![id, kind, device, covered],
            )?;
            transaction.execute(
                "INSERT INTO covers (group_id, kind, device, number) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (group_id, kind, device) DO UPDATE SET number = excluded.number",
                values![id, kind, device, covered],
            )?;
        }
        transaction.execute(
            "DELETE FROM snapshots WHERE group_id = ?1 AND kind = ?2",
            values![id, kind],
        )?;
        transaction.execute(
            "INSERT INTO snapshots (group_id, kind, replaces_to, data) VALUES (?1, ?2, ?3, ?4)",
            values![id, kind, replaces_to, bytes],
        )?;
        check_storage(&mut transaction, id, limits)?;
        transaction.commit()?;
        Ok(())
    }

    /// What the dashboard shows.
    pub fn overview(&mut self, now: u64) -> Answer<Overview> {
        let mut overview = Overview {
            bytes: unsigned(self.database.size()?)?,
            is_file: self.database.path().is_some(),
            group_count: unsigned(self.database.number("SELECT count(*) FROM groups", &[])?)?,
            ..Overview::default()
        };
        for mut row in self.database.query(
            "SELECT hash, expires FROM invitations WHERE expires > ?1 ORDER BY expires, hash",
            values![number(now)?],
        )? {
            overview.invitations.push(Invitation {
                hash: row.bytes(0)?,
                expires: unsigned(row.number(1)?)?,
            });
        }

        let groups = self.database.query(
            &format!(
                "SELECT id, {USED} AS used FROM groups ORDER BY used DESC, id
                 LIMIT {MAX_SHOWN_GROUPS}"
            ),
            &[],
        )?;
        for mut row in groups {
            let id: Id = row.array(0)?;
            let ids: Vec<Id> = self
                .group(&id)?
                .members()
                .filter(|(member, _)| member.role == Role::Device)
                .map(|(member, _)| member.id())
                .collect();
            let mut devices = Vec::new();
            for id in ids {
                let blocked = self
                    .database
                    .number("SELECT blocked FROM members WHERE id = ?1", values![&id])?;
                devices.push(StoredDevice {
                    id,
                    blocked: blocked != 0,
                });
            }
            overview.groups.push(StoredGroup {
                id,
                bytes: unsigned(row.number(1)?)?,
                devices,
            });
        }
        Ok(overview)
    }

    pub fn revoke(&mut self, invitation: &[u8]) -> Answer<()> {
        self.database.execute(
            "DELETE FROM invitations WHERE hash = ?1",
            values![invitation],
        )?;
        Ok(())
    }

    /// Refuses all requests of a device, or allows them again. Returns its group.
    pub fn set_blocked(&mut self, device: &Id, blocked: bool) -> Answer<Id> {
        let mut changed = self
            .database
            .row(
                "UPDATE members SET blocked = ?2 WHERE id = ?1 RETURNING group_id",
                values![device, i64::from(blocked)],
            )?
            .ok_or(Refusal::NotFound)?;
        Ok(changed.array(0)?)
    }

    /// The file of the database, if it is one.
    pub fn path(&self) -> Option<&Path> {
        self.database.path()
    }

    pub fn delete(&mut self, id: &Id) -> Answer<()> {
        self.groups.remove(id);
        // The other tables follow.
        self.database
            .execute("DELETE FROM groups WHERE id = ?1", values![id])?;
        Ok(self.database.forget_deleted()?)
    }
}

pub fn is_postgres(address: &str) -> bool {
    ["postgres://", "postgresql://"]
        .iter()
        .any(|scheme| address.starts_with(scheme))
}

fn hash(invitation: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, invitation.as_bytes())
        .as_ref()
        .to_vec()
}

/// The databases have signed numbers only.
fn number(value: u64) -> Answer<i64> {
    i64::try_from(value).map_err(|_| Error::Damaged.into())
}

fn unsigned(value: i64) -> Result<u64> {
    u64::try_from(value).context("The database is damaged")
}

fn check_devices(group: &Group, limits: &Limits) -> Answer<()> {
    // One member is the recovery key.
    if group.members().count() > limits.devices + 1 {
        return Err(Refusal::TooManyDevices);
    }
    Ok(())
}

/// Stores the last entry of the list, and its new members.
fn store_entry(transaction: &mut Transaction, group: &Group, bytes: &[u8]) -> Answer<()> {
    transaction.execute(
        "INSERT INTO entries (group_id, number, data) VALUES (?1, ?2, ?3)",
        values![group.id(), number(group.head().0)?, bytes],
    )?;
    for (member, _) in group.members() {
        transaction.execute(
            "INSERT INTO members (id, group_id) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            values![&member.id(), group.id()],
        )?;
        let owner = transaction.row(
            "SELECT group_id FROM members WHERE id = ?1",
            values![&member.id()],
        )?;
        // Requests name only the member, so it cannot be in two groups.
        if owner.context("A member is missing")?.array(0)? != *group.id() {
            return Err(Refusal::Exists);
        }
    }
    Ok(())
}

fn check_storage(transaction: &mut Transaction, group: &Id, limits: &Limits) -> Answer<()> {
    let used = transaction.number(
        &format!("SELECT {USED} FROM groups WHERE id = ?1"),
        values![group],
    )?;
    if unsigned(used)? > limits.bytes {
        return Err(Refusal::Full);
    }
    Ok(())
}
