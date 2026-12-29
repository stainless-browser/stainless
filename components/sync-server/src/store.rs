use crate::Limits;
use anyhow::{Context, Result};
use aws_lc_rs::{digest, rand};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use stainless_sync::{
    Authorization, Entry, Error, Group, Id, Page, Position, Request, Role, Sealed, StoredBatch,
    to_hex,
};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Each one starts from the version before. The number of them is the version of the database.
const MIGRATIONS: [&str; 2] = [
    include_str!("schema.sql"),
    "ALTER TABLE members ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0;",
];
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);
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

impl From<rusqlite::Error> for Refusal {
    fn from(error: rusqlite::Error) -> Self {
        Self::Internal(error.into())
    }
}

type Answer<T> = std::result::Result<T, Refusal>;

/// What the server knows about its groups, for the administrator.
#[derive(Debug, Default)]
pub struct Overview {
    /// Of the database.
    pub bytes: u64,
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
    path: PathBuf,
    database: Connection,
    groups: HashMap<Id, Group>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        // SQLite would let others on the computer read a new file.
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)
            .and_then(|_| Connection::open(path).map_err(std::io::Error::other))
            .and_then(|database| Self::prepare(path, database).map_err(std::io::Error::other))
            .with_context(|| format!("Cannot use the database {}", path.display()))
    }

    fn prepare(path: &Path, database: Connection) -> Result<Self> {
        database.busy_timeout(BUSY_TIMEOUT)?;
        // Give space back, and overwrite what was deleted. The first works only before the tables.
        database.pragma_update(None, "auto_vacuum", "FULL")?;
        database.pragma_update(None, "secure_delete", true)?;
        database.pragma_update(None, "foreign_keys", true)?;
        database.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
        let mut store = Self {
            path: path.into(),
            database,
            groups: HashMap::new(),
        };
        let transaction = store.database.transaction()?;
        let version: u32 =
            transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let missing = MIGRATIONS
            .get(usize::try_from(version)?..)
            .with_context(|| format!("A newer server made it (version {version})"))?;
        for migration in missing {
            transaction.execute_batch(migration)?;
        }
        transaction.pragma_update(None, "user_version", u32::try_from(MIGRATIONS.len())?)?;
        transaction.commit()?;
        Ok(store)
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
            params![number(now)?],
        )?;
        self.database.execute(
            "INSERT INTO invitations (hash, expires) VALUES (?1, ?2)",
            params![hash(&code), number(now + INVITATION_SECONDS)?],
        )?;
        Ok(code)
    }

    pub fn is_invited(&self, invitation: &str, now: u64) -> Answer<()> {
        self.database
            .query_row(
                "SELECT 1 FROM invitations WHERE hash = ?1 AND expires > ?2",
                params![hash(invitation), number(now)?],
                |_| Ok(()),
            )
            .optional()?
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
        let transaction = self.database.transaction()?;
        transaction.execute(
            "DELETE FROM invitations WHERE hash = ?1",
            params![hash(invitation)],
        )?;
        let added = transaction.execute(
            "INSERT OR IGNORE INTO groups (id) VALUES (?1)",
            params![group.id()],
        )?;
        if added == 0 {
            return Err(Refusal::Exists);
        }
        store_entry(&transaction, &group, bytes)?;
        transaction.commit()?;
        self.cache(group);
        Ok(())
    }

    /// The group of a member, whose list the server has checked before.
    pub fn group_of(&self, member: &Id) -> Answer<Id> {
        self.find_group(
            member,
            "SELECT group_id, blocked FROM members WHERE id = ?1 AND NOT removed",
        )
    }

    fn find_group(&self, member: &Id, query: &str) -> Answer<Id> {
        let found = self
            .database
            .query_row(query, params![member], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        match found {
            Some((_, true)) => Err(Refusal::Blocked),
            Some((id, false)) => Ok(id),
            None => Err(Refusal::Invalid(Error::NotAMember)),
        }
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

    pub fn entries(&self, group: &Id, from: u64) -> Answer<Vec<Vec<u8>>> {
        let mut statement = self.database.prepare_cached(
            "SELECT data FROM entries WHERE group_id = ?1 AND number >= ?2 ORDER BY number",
        )?;
        let rows = statement.query_map(params![group, number(from)?], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether there are more than `known`.
    pub fn has_entries(&self, group: &Id, known: u64) -> Answer<bool> {
        let mut statement = self
            .database
            .prepare_cached("SELECT 1 FROM entries WHERE group_id = ?1 AND number >= ?2")?;
        Ok(statement.exists(params![group, number(known)?])?)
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
        let transaction = self.database.transaction()?;
        store_entry(&transaction, &group, bytes)?;
        for (member, last_batch) in group.removed() {
            transaction.execute(
                "UPDATE members SET removed = 1 WHERE id = ?1",
                params![member],
            )?;
            transaction.execute(
                "DELETE FROM batches WHERE group_id = ?1 AND author = ?2 AND number > ?3",
                params![id, member, number(last_batch)?],
            )?;
            // Otherwise no later snapshot could have as much as the one that is stored.
            transaction.execute(
                "UPDATE covers SET number = min(number, ?3) WHERE group_id = ?1 AND device = ?2",
                params![id, member, number(last_batch)?],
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
        let transaction = self.database.transaction()?;
        let stored: Option<(i64, Vec<u8>)> = transaction
            .query_row(
                "SELECT position, data FROM batches
                 WHERE group_id = ?1 AND author = ?2 AND number = ?3",
                params![id, member, number(batch)?],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((position, data)) = stored
            && data == bytes
        {
            return Ok(unsigned(position)?);
        }
        let last: i64 = transaction.query_row(
            "SELECT last_batch FROM members WHERE id = ?1",
            params![member],
            |row| row.get(0),
        )?;
        if !current || Some(batch) != unsigned(last)?.checked_add(1) {
            return Err(Refusal::Outdated);
        }
        let position: i64 = transaction.query_row(
            "UPDATE groups SET last_position = last_position + 1 WHERE id = ?1
             RETURNING last_position",
            params![id],
            |row| row.get(0),
        )?;
        transaction.execute(
            "INSERT INTO batches (group_id, position, author, number, kind, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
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
            params![member, number(batch)?],
        )?;
        check_storage(&transaction, id, limits)?;
        transaction.commit()?;
        Ok(unsigned(position)?)
    }

    /// Batches after a position, and the snapshots that someone at that position needs first.
    pub fn page(&self, id: &Id, after: u64, limits: &Limits) -> Answer<Page> {
        let after = number(after)?;
        let mut statement = self.database.prepare_cached(
            "SELECT id FROM snapshots WHERE group_id = ?1 AND replaces_to > ?2 ORDER BY id",
        )?;
        let rows = statement.query_map(params![id, after], |row| row.get(0))?;
        let mut page = Page::default();
        for snapshot in rows {
            page.snapshots.push(unsigned(snapshot?)?);
        }

        let mut statement = self.database.prepare_cached(
            "SELECT position, data FROM batches
             WHERE group_id = ?1 AND position > ?2 ORDER BY position",
        )?;
        let mut rows = statement.query(params![id, after])?;
        let mut size = 0;
        while let Some(row) = rows.next()? {
            let sealed: Vec<u8> = row.get(1)?;
            size += sealed.len();
            if size > limits.page_bytes && !page.batches.is_empty() {
                page.more = 1;
                break;
            }
            let position = unsigned(row.get(0)?)?;
            page.batches.push(StoredBatch { position, sealed });
            page.position = position;
        }
        if page.more == 0 {
            let last = self.database.query_row(
                "SELECT last_position FROM groups WHERE id = ?1",
                [id],
                |row| row.get(0),
            )?;
            page.position = unsigned(last)?;
        }
        Ok(page)
    }

    pub fn snapshot(&self, id: &Id, snapshot: u64) -> Answer<Vec<u8>> {
        self.database
            .query_row(
                "SELECT data FROM snapshots WHERE group_id = ?1 AND id = ?2",
                params![id, number(snapshot)?],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Refusal::NotFound)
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
        let transaction = self.database.transaction()?;

        // It must have everything that the one before had, or that would be lost.
        {
            let mut statement = transaction.prepare_cached(
                "SELECT device, number FROM covers WHERE group_id = ?1 AND kind = ?2",
            )?;
            let mut rows = statement.query(params![id, kind])?;
            while let Some(row) = rows.next()? {
                let covered = covers
                    .get(&row.get::<_, Id>(0)?)
                    .copied()
                    .unwrap_or_default();
                if covered < unsigned(row.get(1)?)? {
                    return Err(Refusal::Outdated);
                }
            }
        }
        let mut replaces_to: i64 = transaction
            .query_row(
                "SELECT replaces_to FROM snapshots WHERE group_id = ?1 AND kind = ?2",
                params![id, kind],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_default();
        for (device, &covered) in covers {
            let last: i64 = transaction.query_row(
                "SELECT last_batch FROM members WHERE id = ?1 AND group_id = ?2",
                params![device, id],
                |row| row.get(0),
            )?;
            if covered > unsigned(last)? {
                return Err(Error::MissingBatches.into());
            }
            let covered = number(covered)?;
            let position: Option<i64> = transaction.query_row(
                "SELECT max(position) FROM batches
                 WHERE group_id = ?1 AND kind = ?2 AND author = ?3 AND number <= ?4",
                params![id, kind, device, covered],
                |row| row.get(0),
            )?;
            replaces_to = replaces_to.max(position.unwrap_or_default());
            transaction.execute(
                "DELETE FROM batches
                 WHERE group_id = ?1 AND kind = ?2 AND author = ?3 AND number <= ?4",
                params![id, kind, device, covered],
            )?;
            transaction.execute(
                "INSERT INTO covers (group_id, kind, device, number) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT DO UPDATE SET number = excluded.number",
                params![id, kind, device, covered],
            )?;
        }
        transaction.execute(
            "DELETE FROM snapshots WHERE group_id = ?1 AND kind = ?2",
            params![id, kind],
        )?;
        transaction.execute(
            "INSERT INTO snapshots (group_id, kind, replaces_to, data) VALUES (?1, ?2, ?3, ?4)",
            params![id, kind, replaces_to, bytes],
        )?;
        check_storage(&transaction, id, limits)?;
        transaction.commit()?;
        Ok(())
    }

    /// What the dashboard shows.
    pub fn overview(&mut self, now: u64) -> Answer<Overview> {
        let mut overview = Overview::default();
        let query = |query| self.database.query_row(query, [], |row| row.get(0));
        overview.bytes = unsigned(query(
            "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
        )?)?;
        overview.group_count = unsigned(query("SELECT count(*) FROM groups")?)?;

        let mut statement = self.database.prepare_cached(
            "SELECT hash, expires FROM invitations WHERE expires > ?1 ORDER BY expires, hash",
        )?;
        let mut rows = statement.query(params![number(now)?])?;
        while let Some(row) = rows.next()? {
            overview.invitations.push(Invitation {
                hash: row.get(0)?,
                expires: unsigned(row.get(1)?)?,
            });
        }
        drop(rows);
        drop(statement);

        let mut statement = self.database.prepare_cached(&format!(
            "SELECT id, {USED} AS used FROM groups ORDER BY used DESC, id LIMIT {MAX_SHOWN_GROUPS}"
        ))?;
        let groups = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<(Id, i64)>>>()?;
        drop(statement);
        for (id, used) in groups {
            let devices: Vec<Id> = self
                .group(&id)?
                .members()
                .filter(|(member, _)| member.role == Role::Device)
                .map(|(member, _)| member.id())
                .collect();
            let mut statement = self
                .database
                .prepare_cached("SELECT blocked FROM members WHERE id = ?1")?;
            let devices = devices
                .into_iter()
                .map(|id| {
                    let blocked = statement.query_row(params![id], |row| row.get(0))?;
                    Ok(StoredDevice { id, blocked })
                })
                .collect::<rusqlite::Result<_>>()?;
            overview.groups.push(StoredGroup {
                id,
                bytes: unsigned(used)?,
                devices,
            });
        }
        Ok(overview)
    }

    pub fn revoke(&mut self, invitation: &[u8]) -> Answer<()> {
        self.database.execute(
            "DELETE FROM invitations WHERE hash = ?1",
            params![invitation],
        )?;
        Ok(())
    }

    /// Refuses all requests of a device, or allows them again. Returns its group.
    pub fn set_blocked(&mut self, device: &Id, blocked: bool) -> Answer<Id> {
        self.database
            .query_row(
                "UPDATE members SET blocked = ?2 WHERE id = ?1 RETURNING group_id",
                params![device, blocked],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Refusal::NotFound)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn delete(&mut self, id: &Id) -> Answer<()> {
        self.groups.remove(id);
        // The other tables follow.
        self.database
            .execute("DELETE FROM groups WHERE id = ?1", params![id])?;
        // Removes the old pages from the log of SQLite too.
        self.database
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }
}

/// Copies the database to an empty or new file, while a server uses it. The copy has nothing that
/// was deleted before.
pub fn back_up(database: &Path, file: &Path) -> Result<()> {
    let to = file
        .to_str()
        .context("The path of the backup is not UTF-8")?;
    Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .and_then(|database| {
            database.busy_timeout(BUSY_TIMEOUT)?;
            database.execute("VACUUM INTO ?1", params![to])
        })
        .with_context(|| format!("Cannot copy the database {}", database.display()))?;
    Ok(())
}

fn hash(invitation: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, invitation.as_bytes())
        .as_ref()
        .to_vec()
}

/// SQLite has signed numbers only.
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
fn store_entry(transaction: &Transaction, group: &Group, bytes: &[u8]) -> Answer<()> {
    transaction.execute(
        "INSERT INTO entries (group_id, number, data) VALUES (?1, ?2, ?3)",
        params![group.id(), number(group.head().0)?, bytes],
    )?;
    for (member, _) in group.members() {
        transaction.execute(
            "INSERT OR IGNORE INTO members (id, group_id) VALUES (?1, ?2)",
            params![member.id(), group.id()],
        )?;
        let owner: Id = transaction.query_row(
            "SELECT group_id FROM members WHERE id = ?1",
            params![member.id()],
            |row| row.get(0),
        )?;
        // Requests name only the member, so it cannot be in two groups.
        if owner != *group.id() {
            return Err(Refusal::Exists);
        }
    }
    Ok(())
}

fn check_storage(transaction: &Transaction, group: &Id, limits: &Limits) -> Answer<()> {
    let used: i64 = transaction.query_row(
        &format!("SELECT {USED} FROM groups WHERE id = ?1"),
        params![group],
        |row| row.get(0),
    )?;
    if unsigned(used)? > limits.bytes {
        return Err(Refusal::Full);
    }
    Ok(())
}
