//! One recorded event, and the hash chain that joins events. The format is public:
//! docs/schemas/audit-event-v1.schema.json.

use crate::crypto::sha256;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: u32 = 1;
const DOMAIN: &str = "stainless-audit-event-v1\n";
pub const FIRST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Completed,
    /// The operation failed or was refused; `detail` says why.
    Failed,
}

/// Who caused an event.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    /// Stainless itself, or the user through its menus and settings.
    App,
    Agent,
    /// A person browsing. Refused unless the settings ask for it.
    Human,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A policy allowed or refused something. Recorded at every level.
    Decision,
    /// Something was changed. Recorded at every level.
    Action,
    /// Something was seen, such as a request or a console message.
    Observation,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Har,
    Trace,
    Console,
    Dom,
    State,
    File,
    Screenshot,
    Video,
}

/// Names evidence by its content. The content itself is stored apart from the event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    pub sha256: String,
    pub bytes: u64,
    pub kind: EvidenceKind,
    pub name: String,
    /// False for content that Stainless cannot search for secrets, such as a picture.
    pub inspected: bool,
}

/// What a component asks to have recorded.
#[derive(Clone, Debug)]
pub struct Entry {
    pub actor: Actor,
    pub kind: Kind,
    pub source: String,
    pub action: String,
    pub outcome: Outcome,
    /// The component's own name for the result, such as `staged`.
    pub result: String,
    pub detail: String,
}

/// Field order is part of the format: the hash covers this exact JSON.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema_version: u32,
    pub sequence: u64,
    /// Seconds since 1970, from the Mac's clock.
    pub time: u64,
    pub actor: Actor,
    pub kind: Kind,
    pub source: String,
    pub action: String,
    pub outcome: Outcome,
    pub result: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceRef>,
    /// Set only when older events were deleted: the last sequence number that is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_through: Option<u64>,
    /// The hash of the event before this one, or zeros for the first.
    pub previous: String,
    pub hash: String,
}

impl Event {
    pub(crate) fn after(
        last: Option<&Self>,
        entry: Entry,
        evidence: Vec<EvidenceRef>,
        removed_through: Option<u64>,
        time: u64,
    ) -> Result<Self> {
        let (sequence, previous) = match last {
            Some(last) => (
                last.sequence.checked_add(1).context("The log is full")?,
                last.hash.clone(),
            ),
            None => (1, FIRST.into()),
        };
        let mut event = Self {
            schema_version: SCHEMA_VERSION,
            sequence,
            time,
            actor: entry.actor,
            kind: entry.kind,
            source: entry.source,
            action: entry.action,
            outcome: entry.outcome,
            result: entry.result,
            detail: entry.detail,
            evidence,
            removed_through,
            previous,
            hash: String::new(),
        };
        event.hash = event.expected_hash()?;
        Ok(event)
    }

    pub(crate) fn repeats(&self, entry: &Entry) -> bool {
        self.source == entry.source
            && self.action == entry.action
            && self.outcome == entry.outcome
            && self.result == entry.result
            && self.detail == entry.detail
    }

    pub(crate) fn expected_hash(&self) -> Result<String> {
        let unsealed = Self {
            hash: String::new(),
            ..self.clone()
        };
        Ok(sha256(&[
            DOMAIN.as_bytes(),
            &serde_json::to_vec(&unsealed)?,
        ]))
    }
}

/// Checks events in the JSON Lines format and returns them.
pub fn parse(bytes: &[u8]) -> Result<Vec<Event>> {
    let events = lines(bytes)?;
    check(&events, &[])?;
    Ok(events)
}

pub(crate) fn lines(bytes: &[u8]) -> Result<Vec<Event>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    bytes
        .strip_suffix(b"\n")
        .context("The last event is incomplete")?
        .split(|byte| *byte == b'\n')
        .enumerate()
        .map(|(index, line)| {
            let event: Event = serde_json::from_slice(line)
                .with_context(|| format!("Line {} is not a valid event", index + 1))?;
            ensure!(
                serde_json::to_vec(&event)? == line,
                "Line {} is not in the standard form",
                index + 1
            );
            Ok(event)
        })
        .collect()
}

/// Checks each event and that none is missing. `redacted` lists events whose text was hidden
/// after they were sealed, so that only their place in the chain can be checked.
pub(crate) fn check(events: &[Event], redacted: &[u64]) -> Result<()> {
    let Some(first) = events.first() else {
        return Ok(());
    };
    for (index, event) in events.iter().enumerate() {
        let sequence = event.sequence;
        ensure!(
            event.schema_version == SCHEMA_VERSION,
            "Event {sequence} has unknown version {}",
            event.schema_version
        );
        ensure!(
            redacted.contains(&sequence) || event.hash == event.expected_hash()?,
            "Event {sequence} was changed after it was written"
        );
        if let Some(last) = index.checked_sub(1).map(|index| &events[index]) {
            ensure!(
                last.sequence.checked_add(1) == Some(sequence) && event.previous == last.hash,
                "Events are missing or out of order before event {sequence}"
            );
        }
    }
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
        "The log does not account for the events before event {}",
        first.sequence
    );
    Ok(())
}

pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("The Mac's clock is before 1970")?
        .as_secs())
}
