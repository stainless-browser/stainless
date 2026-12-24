use crate::event::{Actor, Entry, EvidenceKind, Kind, Outcome};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

/// How much is recorded. Decisions and actions are recorded at every level.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Decisions, actions, and failed observations.
    ActionsAndErrors,
    /// Every event, but no video.
    #[default]
    Timeline,
    /// Every event and video.
    FullSession,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub schema_version: u32,
    pub level: Level,
    /// Events older than this are deleted. 0 keeps them until the log is full.
    pub keep_days: u32,
    /// Ordinary browsing by a person. Nothing in Stainless records it today.
    pub record_human: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            level: Level::default(),
            keep_days: 365,
            record_human: false,
        }
    }
}

impl Settings {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(self.schema_version == 1, "Unsupported audit settings");
        ensure!(self.keep_days <= 3650, "Keep events for at most 3650 days");
        Ok(())
    }

    pub(crate) fn accepts(&self, entry: &Entry) -> bool {
        (entry.actor != Actor::Human || self.record_human)
            && (entry.kind != Kind::Observation
                || entry.outcome == Outcome::Failed
                || self.level != Level::ActionsAndErrors)
    }

    pub(crate) fn accepts_evidence(&self, kind: EvidenceKind) -> bool {
        kind != EvidenceKind::Video || self.level == Level::FullSession
    }
}
