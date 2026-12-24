use crate::adapters::clean;
use crate::crypto::{Keys, Recipient, Secret, sha256, verify};
use crate::event::{
    self, Actor, Entry, Event, EvidenceKind, EvidenceRef, Kind, Outcome, check, now,
};
use crate::redact::{Finding, Redactor, Rules};
use crate::settings::Settings;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use fs2::FileExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

const LOG: &str = "events.log";
const CHECKPOINT: &str = "checkpoint.json";
const SETTINGS: &str = "settings.json";
const RULES: &str = "detection.json";
const EVIDENCE: &str = "evidence";
const LOCK: &str = "audit.lock";
const LOCK_ATTEMPTS: u32 = 100;
const LOCK_PAUSE: Duration = Duration::from_millis(20);
const DAY: u64 = 24 * 60 * 60;
const MAX_DETAIL: usize = 2000;
const MAX_NAME: usize = 200;
const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const CHECKPOINT_DOMAIN: &str = "stainless-audit-checkpoint-v1\n";
pub(crate) const MAX_ATTACHMENT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub log_bytes: u64,
    pub evidence_bytes: u64,
}

const LIMITS: Limits = Limits {
    log_bytes: 2 * 1024 * 1024,
    evidence_bytes: 256 * 1024 * 1024,
};

/// A signed statement of how far the log reached.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub schema_version: u32,
    pub scope: String,
    pub sequence: u64,
    pub hash: String,
    pub time: u64,
    pub public_key: String,
    #[serde(default)]
    pub signature: String,
}

impl Checkpoint {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&Self {
            signature: String::new(),
            ..self.clone()
        })?)
    }

    pub fn verify(&self) -> Result<()> {
        ensure!(self.schema_version == 1, "Unknown checkpoint version");
        verify(
            &self.public_key,
            CHECKPOINT_DOMAIN,
            &self.message()?,
            &self.signature,
        )
        .context("The checkpoint was changed")
    }

    /// Checks that these events are the ones that were signed, up to the checkpoint.
    pub(crate) fn covers(&self, events: &[Event]) -> Result<()> {
        ensure!(
            events
                .last()
                .is_some_and(|last| last.sequence >= self.sequence),
            "Events up to number {} are missing from the end",
            self.sequence
        );
        ensure!(
            events
                .iter()
                .any(|event| event.sequence == self.sequence && event.hash == self.hash),
            "Event {} is not the one that was signed",
            self.sequence
        );
        Ok(())
    }
}

/// Something to keep with an event.
pub struct Attachment {
    pub kind: EvidenceKind,
    pub name: String,
    pub bytes: Vec<u8>,
}

/// One scope's log and evidence: the app today, one profile or workspace later. Each scope has
/// its own folder and its own secret.
pub struct Store {
    folder: PathBuf,
    pub(crate) scope: String,
    pub(crate) keys: Keys,
    pub(crate) home: Option<PathBuf>,
    limits: Limits,
}

impl Store {
    /// The parent of `folder` must exist. Paths in `home` are shortened.
    pub fn open(folder: &Path, scope: &str, home: Option<&Path>, secret: &Secret) -> Result<Self> {
        ensure!(
            !scope.is_empty()
                && scope.len() <= 64
                && scope
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
            "Invalid audit scope"
        );
        for path in [folder, &folder.join(EVIDENCE)] {
            create_folder(path)?;
        }
        Ok(Self {
            folder: folder.into(),
            scope: scope.into(),
            keys: Keys::new(secret)?,
            home: home.map(Into::into),
            limits: LIMITS,
        })
    }

    /// Whether anything was recorded, without needing the key.
    pub fn exists(folder: &Path) -> bool {
        folder.join(LOG).symlink_metadata().is_ok()
            || folder.join(CHECKPOINT).symlink_metadata().is_ok()
    }

    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    #[cfg(test)]
    pub(crate) fn replace_for_test(&self, events: &[Event]) -> Result<()> {
        self.rewrite(events)
    }

    pub fn read(&self) -> Result<Vec<Event>> {
        let _lock = self.lock()?;
        self.events()
    }

    /// The events and the checkpoint from the same moment.
    pub(crate) fn snapshot(&self) -> Result<(Vec<Event>, Option<Checkpoint>)> {
        let _lock = self.lock()?;
        Ok((self.events()?, self.checkpoint()?))
    }

    pub fn record(&self, entry: Entry) -> Result<()> {
        self.write(entry, Vec::new(), false).map(|_| ())
    }

    /// For routine operations: skips an entry that repeats the last one for the same action.
    pub fn record_change(&self, entry: Entry) -> Result<()> {
        self.write(entry, Vec::new(), true).map(|_| ())
    }

    /// Records an event with evidence, and returns what was hidden in that evidence.
    pub fn attach(&self, entry: Entry, attachments: Vec<Attachment>) -> Result<Vec<Finding>> {
        self.write(entry, attachments, false)
    }

    /// What one piece of evidence holds, or None if it is missing.
    pub fn evidence(&self, reference: &EvidenceRef) -> Result<Option<Vec<u8>>> {
        let path = self.evidence_path(&reference.sha256);
        let Some(sealed) = read_file(&path, MAX_ATTACHMENT_BYTES + 1024)? else {
            return Ok(None);
        };
        let bytes = self
            .keys
            .open(&self.context("evidence", &reference.sha256), &sealed)?;
        ensure!(
            bytes.len() as u64 == reference.bytes && sha256(&[&bytes]) == reference.sha256,
            "Evidence was changed"
        );
        Ok(Some(bytes))
    }

    pub fn settings(&self) -> Result<Settings> {
        let settings: Settings = self.config(SETTINGS)?;
        settings.validate()?;
        Ok(settings)
    }

    pub fn configure(&self, settings: Settings) -> Result<()> {
        settings.validate()?;
        {
            let _lock = self.lock()?;
            replace_file(&self.folder, SETTINGS, &serde_json::to_vec(&settings)?)?;
        }
        self.record(audit_entry(
            "configure",
            "saved",
            format!(
                "Level {}, {}, browsing by people {}.",
                serde_json::to_value(settings.level)?
                    .as_str()
                    .unwrap_or_default(),
                match settings.keep_days {
                    0 => "events kept until the log is full".into(),
                    days => format!("events kept for {days} days"),
                },
                if settings.record_human {
                    "recorded"
                } else {
                    "not recorded"
                }
            ),
        ))
    }

    pub fn redactor(&self, source: &str) -> Result<Redactor> {
        let rules: Rules = self.config(RULES)?;
        Redactor::new(&rules, source, self.home.as_deref())
            .with_context(|| format!("Cannot use {RULES}"))
    }

    pub fn recipient(&self) -> Result<Recipient> {
        self.keys.recipient()
    }

    pub fn public_key(&self) -> String {
        self.keys.public_key()
    }

    /// Deletes every event and all evidence. A new log says that this happened.
    pub fn erase(&self) -> Result<()> {
        {
            let _lock = self.lock()?;
            // The checkpoint goes last: without the log it proves that something is missing.
            for path in [
                self.folder.join(LOG),
                self.folder.join(EVIDENCE),
                self.folder.join(CHECKPOINT),
            ] {
                let removed = if path.is_dir() {
                    fs::remove_dir_all(&path)
                } else {
                    fs::remove_file(&path)
                };
                match removed {
                    Err(error) if error.kind() != ErrorKind::NotFound => {
                        return Err(error).context("Cannot erase the audit log");
                    }
                    _ => {}
                }
            }
            create_folder(&self.folder.join(EVIDENCE))?;
        }
        self.record(audit_entry(
            "erase",
            "erased",
            "The user erased the earlier history.".into(),
        ))
    }

    fn write(
        &self,
        entry: Entry,
        attachments: Vec<Attachment>,
        only_changes: bool,
    ) -> Result<Vec<Finding>> {
        let settings = self.settings_or_default();
        if !settings.accepts(&entry) {
            ensure!(
                attachments.is_empty(),
                "The recording settings do not allow this evidence"
            );
            return Ok(Vec::new());
        }
        let detail = shorten(
            &self.redactor(&entry.source)?.text(&entry.detail),
            MAX_DETAIL,
        );
        let entry = Entry { detail, ..entry };
        // Searching a large file takes seconds, and must not keep others from the log.
        let mut redactor = self.redactor("evidence")?;
        let evidence = attachments
            .into_iter()
            .map(|attachment| self.prepare(attachment, &settings, &mut redactor))
            .collect::<Result<Vec<_>>>()?;
        let _lock = self.lock()?;
        let mut events = match self.events() {
            Ok(events) => events,
            Err(error) => {
                let kept = self.set_aside()?;
                let mut notice = audit_entry(
                    "restart",
                    "damaged",
                    format!("{error:#}. The old log was kept as {kept}."),
                );
                notice.outcome = Outcome::Failed;
                let mut events = Vec::new();
                self.append(&mut events, notice, Vec::new())?;
                events
            }
        };
        let repeated = only_changes
            && events
                .iter()
                .rfind(|event| event.source == entry.source && event.action == entry.action)
                .is_some_and(|event| event.repeats(&entry));
        if !repeated {
            let mut references = Vec::new();
            for (reference, bytes) in evidence {
                self.keep(&reference, &bytes)?;
                references.push(reference);
            }
            self.append(&mut events, entry, references)?;
        }
        self.enforce_retention(events, &settings)?;
        Ok(redactor.findings())
    }

    /// Removes secrets from one attachment and names the result.
    fn prepare(
        &self,
        attachment: Attachment,
        settings: &Settings,
        redactor: &mut Redactor,
    ) -> Result<(EvidenceRef, Vec<u8>)> {
        ensure!(
            settings.accepts_evidence(attachment.kind),
            "Video is recorded only at the level full_session"
        );
        ensure!(
            attachment.bytes.len() as u64 <= MAX_ATTACHMENT_BYTES.min(self.limits.evidence_bytes),
            "This file is too large to attach"
        );
        let name = shorten(&redactor.text(&attachment.name), MAX_NAME);
        let (bytes, inspected) = clean(attachment.kind, attachment.bytes, redactor)?;
        ensure!(
            bytes.len() as u64 <= MAX_ATTACHMENT_BYTES,
            "This file is too large to attach"
        );
        let reference = EvidenceRef {
            sha256: sha256(&[&bytes]),
            bytes: bytes.len() as u64,
            kind: attachment.kind,
            name,
            inspected,
        };
        Ok((reference, bytes))
    }

    /// Encrypts and stores evidence. Equal content is stored once.
    fn keep(&self, reference: &EvidenceRef, bytes: &[u8]) -> Result<()> {
        if !matches!(self.evidence(reference), Ok(Some(_))) {
            let sealed = self
                .keys
                .seal(&self.context("evidence", &reference.sha256), bytes)?;
            replace_file(
                &self.folder.join(EVIDENCE),
                &self.keys.file_name(&reference.sha256),
                &sealed,
            )?;
        }
        Ok(())
    }

    fn evidence_path(&self, content: &str) -> PathBuf {
        self.folder
            .join(EVIDENCE)
            .join(self.keys.file_name(content))
    }

    fn context(&self, purpose: &str, name: &str) -> String {
        format!("stainless-audit-{purpose}-v1\n{}\n{name}", self.scope)
    }

    fn seal(&self, event: &Event) -> Result<String> {
        let sealed = self.keys.seal(
            &self.context("event", &event.sequence.to_string()),
            &serde_json::to_vec(event)?,
        )?;
        Ok(format!("{} {}\n", event.sequence, BASE64.encode(sealed)))
    }

    /// Reads and checks the whole log.
    fn events(&self) -> Result<Vec<Event>> {
        self.checked_events()
            .context("The audit log is damaged or was changed")
    }

    fn checked_events(&self) -> Result<Vec<Event>> {
        let limit = 2 * self.limits.log_bytes;
        let text = read_file(&self.folder.join(LOG), limit)?.unwrap_or_default();
        let mut events = Vec::new();
        if !text.is_empty() {
            let text = std::str::from_utf8(&text)
                .ok()
                .and_then(|text| text.strip_suffix('\n'))
                .context("The last event is incomplete")?;
            for line in text.split('\n') {
                let (sequence, sealed) = line
                    .split_once(' ')
                    .context("A line is not an encrypted event")?;
                let event: Event = BASE64
                    .decode(sealed)
                    .map_err(anyhow::Error::from)
                    .and_then(|sealed| self.keys.open(&self.context("event", sequence), &sealed))
                    .and_then(|event| Ok(serde_json::from_slice(&event)?))
                    .with_context(|| format!("Cannot read event {sequence}"))?;
                events.push(event);
            }
        }
        check(&events, &[])?;
        match self.checkpoint()? {
            Some(checkpoint) => checkpoint.covers(&events)?,
            // A crash can leave the first event without its checkpoint, but no later one.
            None => ensure!(events.len() <= 1, "The signed checkpoint is missing"),
        }
        Ok(events)
    }

    fn checkpoint(&self) -> Result<Option<Checkpoint>> {
        let Some(bytes) = read_file(&self.folder.join(CHECKPOINT), MAX_CONFIG_BYTES)? else {
            return Ok(None);
        };
        let checkpoint: Checkpoint =
            serde_json::from_slice(&bytes).context("The checkpoint is damaged")?;
        checkpoint.verify()?;
        ensure!(
            checkpoint.public_key == self.keys.public_key() && checkpoint.scope == self.scope,
            "The checkpoint belongs to another log"
        );
        Ok(Some(checkpoint))
    }

    fn sign(&self, last: &Event) -> Result<()> {
        let mut checkpoint = Checkpoint {
            schema_version: 1,
            scope: self.scope.clone(),
            sequence: last.sequence,
            hash: last.hash.clone(),
            time: last.time,
            public_key: self.keys.public_key(),
            signature: String::new(),
        };
        checkpoint.signature = self.keys.sign(CHECKPOINT_DOMAIN, &checkpoint.message()?);
        replace_file(&self.folder, CHECKPOINT, &serde_json::to_vec(&checkpoint)?)
    }

    fn append(
        &self,
        events: &mut Vec<Event>,
        entry: Entry,
        evidence: Vec<EvidenceRef>,
    ) -> Result<()> {
        let event = Event::after(events.last(), entry, evidence, None, now()?)?;
        let line = self.seal(&event)?;
        let mut file = options()
            .append(true)
            .create(true)
            .open(self.folder.join(LOG))
            .context("Cannot write the audit log")?;
        let length = file.metadata()?.len();
        if let Err(error) = file
            .write_all(line.as_bytes())
            .and_then(|()| file.sync_all())
        {
            file.set_len(length)
                .context("Cannot remove an incomplete audit event")?;
            return Err(error).context("Cannot write the audit log");
        }
        self.sign(&event)?;
        events.push(event);
        Ok(())
    }

    /// Deletes the oldest events that are too old or do not fit, with their evidence, and
    /// records how many are gone.
    fn enforce_retention(&self, mut events: Vec<Event>, settings: &Settings) -> Result<()> {
        let mut remove = 0;
        if fs::metadata(self.folder.join(LOG))?.len() > self.limits.log_bytes {
            remove = events.len() / 2;
        }
        if settings.keep_days > 0 {
            let age = u64::from(settings.keep_days) * DAY;
            let oldest = now()?.saturating_sub(age);
            // A day of tolerance, so that a busy log is not rewritten for each event.
            if events
                .first()
                .is_some_and(|event| event.time < oldest.saturating_sub(DAY))
            {
                remove = remove.max(events.partition_point(|event| event.time < oldest));
            }
        }
        while remove < events.len()
            && referenced(&events[remove..]).values().sum::<u64>() > self.limits.evidence_bytes
        {
            remove += 1;
        }
        // The newest event stays, so that the chain has something to continue from.
        remove = remove.min(events.len().saturating_sub(1));
        if remove == 0 {
            return Ok(());
        }
        let mut kept = events.split_off(remove);
        let removed = events.last().context("Nothing to remove")?.sequence;
        let notice = audit_entry(
            "retention",
            "trimmed",
            format!("Deleted events up to number {removed}, as the size and age limits require."),
        );
        let notice = Event::after(kept.last(), notice, Vec::new(), Some(removed), now()?)?;
        kept.push(notice);
        self.rewrite(&kept)?;
        self.collect_garbage(&kept)
    }

    fn rewrite(&self, events: &[Event]) -> Result<()> {
        let mut text = String::new();
        for event in events {
            text.push_str(&self.seal(event)?);
        }
        replace_file(&self.folder, LOG, text.as_bytes())?;
        self.sign(events.last().context("Nothing was kept")?)
    }

    /// Deletes evidence that no event names any more.
    fn collect_garbage(&self, events: &[Event]) -> Result<()> {
        let names: HashSet<String> = referenced(events)
            .keys()
            .map(|content| self.keys.file_name(content))
            .collect();
        for file in fs::read_dir(self.folder.join(EVIDENCE))? {
            let file = file?;
            if !file
                .file_name()
                .to_str()
                .is_some_and(|name| names.contains(name))
            {
                fs::remove_file(file.path()).context("Cannot delete old evidence")?;
            }
        }
        Ok(())
    }

    /// Keeps a damaged log and its evidence, and returns the new folder's name.
    fn set_aside(&self) -> Result<String> {
        let time = now()?;
        for attempt in 0..100 {
            let name = format!("damaged-{time}-{attempt}");
            let target = self.folder.join(&name);
            if target.symlink_metadata().is_ok() {
                continue;
            }
            create_folder(&target)?;
            for part in [LOG, CHECKPOINT, EVIDENCE] {
                match fs::rename(self.folder.join(part), target.join(part)) {
                    Err(error) if error.kind() != ErrorKind::NotFound => {
                        return Err(error).context("Cannot set the damaged log aside");
                    }
                    _ => {}
                }
            }
            create_folder(&self.folder.join(EVIDENCE))?;
            return Ok(name);
        }
        bail!("Cannot find a free name for the damaged audit log")
    }

    fn config<T: Default + DeserializeOwned>(&self, name: &str) -> Result<T> {
        match read_file(&self.folder.join(name), MAX_CONFIG_BYTES)? {
            Some(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("Cannot use {name}"))
            }
            None => Ok(T::default()),
        }
    }

    /// Damaged settings must not stop the recording.
    fn settings_or_default(&self) -> Settings {
        self.settings().unwrap_or_else(|error| {
            eprintln!("Stainless audit log: using the default settings: {error:#}");
            Settings::default()
        })
    }

    /// Keeps separate Stainless processes from mixing their events. Gives up after a while,
    /// because no operation may hang on its log.
    fn lock(&self) -> Result<File> {
        let file = options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.folder.join(LOCK))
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
        bail!("Another Stainless process is using the audit log")
    }
}

fn audit_entry(action: &str, result: &str, detail: String) -> Entry {
    Entry {
        actor: Actor::App,
        kind: Kind::Action,
        source: "audit".into(),
        action: action.into(),
        outcome: Outcome::Completed,
        result: result.into(),
        detail,
    }
}

/// The different pieces of evidence that events name, with their sizes.
fn referenced(events: &[event::Event]) -> BTreeMap<&str, u64> {
    events
        .iter()
        .flat_map(|event| &event.evidence)
        .map(|evidence| (evidence.sha256.as_str(), evidence.bytes))
        .collect()
}

fn shorten(text: &str, limit: usize) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text,
    }
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
}

fn create_folder(path: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => ensure!(
            path.symlink_metadata()?.is_dir(),
            "The audit log's folder is not a folder"
        ),
        result => result.context("Cannot create the audit log's folder")?,
    }
    Ok(())
}

pub(crate) fn read_file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let file = match options().read(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("Cannot open {}", path.display())),
    };
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a file",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "{} is too large",
        path.display()
    );
    Ok(Some(bytes))
}

fn replace_file(folder: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut temporary = tempfile::NamedTempFile::new_in(folder)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(folder.join(name))
        .with_context(|| format!("Cannot save {name}"))?;
    File::open(folder)?.sync_all()?;
    Ok(())
}
