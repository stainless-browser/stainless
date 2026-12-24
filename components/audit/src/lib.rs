//! An append-only log of security-relevant decisions. See docs/audit-log.md.

mod redact;

use anyhow::{Context, Result, ensure};
use fs2::FileExt;
pub use redact::redact;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const FILE_NAME: &str = "audit.jsonl";
const LOCK_NAME: &str = "audit.lock";
const LOCK_ATTEMPTS: u32 = 100;
const LOCK_PAUSE: Duration = Duration::from_millis(20);
const SCHEMA_VERSION: u32 = 1;
const DOMAIN: &[u8] = b"stainless-audit-event-v1\n";
const FIRST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Completed,
    /// The operation failed or was refused; `detail` says why.
    Failed,
}

/// What a component asks to have recorded.
#[derive(Clone, Debug)]
pub struct Entry {
    pub source: String,
    pub action: String,
    pub outcome: Outcome,
    /// The component's own name for the result, such as `staged`.
    pub result: String,
    pub detail: String,
}

/// One line of the log. Field order is part of the format: the hash covers this exact JSON.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema_version: u32,
    pub sequence: u64,
    /// Seconds since 1970, from the Mac's clock.
    pub time: u64,
    pub source: String,
    pub action: String,
    pub outcome: Outcome,
    pub result: String,
    pub detail: String,
    /// Set only when older events were deleted: the last sequence number that is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_through: Option<u64>,
    /// The hash of the event before this one, or zeros for the first.
    pub previous: String,
    pub hash: String,
}

impl Event {
    fn new(
        entry: Entry,
        sequence: u64,
        time: u64,
        previous: String,
        removed_through: Option<u64>,
    ) -> Result<Self> {
        let mut event = Self {
            schema_version: SCHEMA_VERSION,
            sequence,
            time,
            source: entry.source,
            action: entry.action,
            outcome: entry.outcome,
            result: entry.result,
            detail: entry.detail,
            removed_through,
            previous,
            hash: String::new(),
        };
        event.hash = event.expected_hash()?;
        Ok(event)
    }

    fn after(last: Option<&Self>, entry: Entry, removed_through: Option<u64>) -> Result<Self> {
        let (sequence, previous) = match last {
            Some(last) => (
                last.sequence.checked_add(1).context("The log is full")?,
                last.hash.clone(),
            ),
            None => (1, FIRST.into()),
        };
        Self::new(entry, sequence, now()?, previous, removed_through)
    }

    fn repeats(&self, entry: &Entry) -> bool {
        self.outcome == entry.outcome && self.result == entry.result && self.detail == entry.detail
    }

    fn expected_hash(&self) -> Result<String> {
        let unsealed = Self {
            hash: String::new(),
            ..self.clone()
        };
        let digest = Sha256::new()
            .chain_update(DOMAIN)
            .chain_update(serde_json::to_vec(&unsealed)?)
            .finalize();
        let mut hash = String::with_capacity(FIRST.len());
        for byte in digest {
            write!(hash, "{byte:02x}")?;
        }
        Ok(hash)
    }

    fn line(&self) -> Result<Vec<u8>> {
        let mut line = serde_json::to_vec(self)?;
        line.push(b'\n');
        Ok(line)
    }
}

/// Checks a whole log and returns its events.
pub fn parse(bytes: &[u8]) -> Result<Vec<Event>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let body = bytes
        .strip_suffix(b"\n")
        .context("The last event is incomplete")?;
    let mut events: Vec<Event> = Vec::new();
    for (index, line) in body.split(|byte| *byte == b'\n').enumerate() {
        let number = index + 1;
        let event: Event = serde_json::from_slice(line)
            .with_context(|| format!("Line {number} is not a valid event"))?;
        ensure!(
            event.schema_version == SCHEMA_VERSION,
            "Line {number} has unknown version {}",
            event.schema_version
        );
        ensure!(
            serde_json::to_vec(&event)? == line && event.hash == event.expected_hash()?,
            "Line {number} was changed after it was written"
        );
        if let Some(last) = events.last() {
            ensure!(
                last.sequence.checked_add(1) == Some(event.sequence) && event.previous == last.hash,
                "Events are missing or out of order before line {number}"
            );
        }
        events.push(event);
    }
    let first = &events[0];
    // Retention always leaves an event that says what it removed.
    let removed = events
        .iter()
        .filter_map(|event| event.removed_through)
        .max();
    ensure!(
        if first.sequence == 1 {
            first.previous == FIRST && removed.is_none()
        } else {
            removed == first.sequence.checked_sub(1)
        },
        "The log does not account for the events before line 1"
    );
    Ok(events)
}

pub struct Log {
    folder: PathBuf,
    home: Option<String>,
    max_bytes: u64,
}

impl Log {
    /// `folder` must exist. Paths in `home` are shortened.
    pub fn new(folder: &Path, home: Option<&Path>) -> Self {
        Self {
            folder: folder.into(),
            home: home.and_then(Path::to_str).map(Into::into),
            max_bytes: MAX_BYTES,
        }
    }

    pub fn path(&self) -> PathBuf {
        self.folder.join(FILE_NAME)
    }

    pub fn read(&self) -> Result<Vec<Event>> {
        let _lock = self.lock()?;
        self.parse(&self.bytes()?)
    }

    pub fn record(&self, entry: Entry) -> Result<()> {
        self.write(entry, false)
    }

    /// For routine operations: skips an entry that repeats the last one for the same action.
    pub fn record_change(&self, entry: Entry) -> Result<()> {
        self.write(entry, true)
    }

    fn write(&self, entry: Entry, only_changes: bool) -> Result<()> {
        let _lock = self.lock()?;
        let entry = Entry {
            detail: redact(&entry.detail, self.home.as_deref()),
            ..entry
        };
        let bytes = self.bytes()?;
        let mut events = match self.parse(&bytes) {
            Ok(events) => events,
            Err(error) => {
                let kept = self.set_aside()?;
                let notice = Entry {
                    source: "audit".into(),
                    action: "restart".into(),
                    outcome: Outcome::Failed,
                    result: "damaged".into(),
                    detail: format!("{error:#}. The old log was kept as {kept}."),
                };
                let first = Event::new(notice, 1, now()?, FIRST.into(), None)?;
                self.append(&first)?;
                vec![first]
            }
        };
        if only_changes
            && events
                .iter()
                .rfind(|event| event.source == entry.source && event.action == entry.action)
                .is_some_and(|event| event.repeats(&entry))
        {
            return Ok(());
        }
        let event = Event::after(events.last(), entry, None)?;
        self.append(&event)?;
        events.push(event);
        self.enforce_retention(events)
    }

    /// Keeps the updater and profile helpers, which are separate processes, from mixing their
    /// events. Gives up after a while, because no operation may hang on its log.
    fn lock(&self) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.folder.join(LOCK_NAME))
            .context("Cannot open the audit log's lock")?;
        for _ in 0..LOCK_ATTEMPTS {
            match FileExt::try_lock_exclusive(&file) {
                Ok(()) => return Ok(file),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(LOCK_PAUSE);
                }
                Err(error) => return Err(error).context("Cannot lock the audit log"),
            }
        }
        anyhow::bail!("Another Stainless process is using the audit log")
    }

    fn parse(&self, bytes: &[u8]) -> Result<Vec<Event>> {
        ensure!(
            bytes.len() as u64 <= self.read_limit(),
            "The audit log is too large"
        );
        parse(bytes).context("The audit log is damaged or was changed")
    }

    fn read_limit(&self) -> u64 {
        2 * self.max_bytes
    }

    fn bytes(&self) -> Result<Vec<u8>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path())
        {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error).context("Cannot open the audit log"),
        };
        ensure!(file.metadata()?.is_file(), "The audit log is not a file");
        let mut bytes = Vec::new();
        file.take(self.read_limit() + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn append(&self, event: &Event) -> Result<()> {
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path())
            .context("Cannot write the audit log")?;
        let length = file.metadata()?.len();
        let written = file
            .write_all(&event.line()?)
            .and_then(|()| file.sync_all());
        if let Err(error) = written {
            file.set_len(length)
                .context("Cannot remove an incomplete audit event")?;
            return Err(error).context("Cannot write the audit log");
        }
        Ok(())
    }

    /// Keeps a damaged log as evidence and returns its new name.
    fn set_aside(&self) -> Result<String> {
        let time = now()?;
        for attempt in 0..100 {
            let name = format!("audit-damaged-{time}-{attempt}.jsonl");
            let target = self.folder.join(&name);
            if target.symlink_metadata().is_err() {
                fs::rename(self.path(), target).context("Cannot set the damaged log aside")?;
                return Ok(name);
            }
        }
        anyhow::bail!("Cannot find a free name for the damaged audit log")
    }

    /// Deletes the older half of a full log and records how much is gone.
    fn enforce_retention(&self, mut events: Vec<Event>) -> Result<()> {
        if fs::metadata(self.path())?.len() <= self.max_bytes || events.len() < 2 {
            return Ok(());
        }
        let kept = events.split_off(events.len() / 2);
        let removed = events.last().context("Nothing to remove")?.sequence;
        let notice = Entry {
            source: "audit".into(),
            action: "retention".into(),
            outcome: Outcome::Completed,
            result: "trimmed".into(),
            detail: format!("Deleted events up to number {removed} because the log was full."),
        };
        let notice = Event::after(kept.last(), notice, Some(removed))?;
        let mut temporary = tempfile::NamedTempFile::new_in(&self.folder)?;
        for event in kept.iter().chain([&notice]) {
            temporary.write_all(&event.line()?)?;
        }
        temporary.as_file().sync_all()?;
        temporary.persist(self.path())?;
        File::open(&self.folder)?.sync_all()?;
        Ok(())
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("The Mac's clock is before 1970")?
        .as_secs())
}

#[cfg(test)]
mod tests;
