//! Records what the updater and the profile helper did.

use crate::Status;
use crate::privacy::Change;
use anyhow::{Context, Result};
use stainless_audit::{Actor, Entry, Keychain, Kind, Outcome, Store};
use stainless_profiles::native::Decision;
use std::path::{Path, PathBuf};

const SCOPE: &str = "app";

/// Opens the app's own audit log, and creates its key when there is none.
pub fn open(state: &Path) -> Result<Store> {
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME is unset")?);
    let folder = state.join("audit");
    let secret = Keychain::login(&home).load_or_create(SCOPE)?;
    Store::open(&folder, SCOPE, Some(&home), &secret)
}

/// Records what an operation decided. A log that cannot be written must not stop updates.
pub fn record(state: &Path, operation: &str, result: &Result<Status>) {
    if let Some((entry, routine)) = entry(operation, result) {
        write(state, |store| {
            if routine {
                store.record_change(entry)
            } else {
                store.record(entry)
            }
        });
    }
}

/// Returns what to record, and whether an unchanged result can be skipped.
fn entry(operation: &str, result: &Result<Status>) -> Option<(Entry, bool)> {
    let (kind, routine) = match operation {
        "check" | "reconcile" => (Kind::Decision, true),
        "authorize" | "forget" | "import" | "install" | "set-mirrors" => (Kind::Action, false),
        // Reading something decides nothing, and an unknown name is not an operation.
        _ => return None,
    };
    let (outcome, name, detail) = match result {
        Ok(status) => (
            Outcome::Completed,
            status.state.clone(),
            match &status.version {
                Some(version) => format!("{version}: {}", status.message),
                None => status.message.clone(),
            },
        ),
        Err(error) => (Outcome::Failed, "error".into(), format!("{error:#}")),
    };
    let entry = Entry {
        actor: Actor::App,
        kind,
        source: "updater".into(),
        action: operation.into(),
        outcome,
        result: name,
        detail,
    };
    Some((entry, routine))
}

/// Records a change to managed profiles, which happened if it was committed, even when the
/// helper then failed to report it.
pub fn record_profile_change(state: &Path, decision: &Decision, result: &Result<()>) {
    let (outcome, name, detail) = match (&decision.committed, result) {
        (Some(detail), _) => (Outcome::Completed, "committed", detail.clone()),
        (None, Err(error)) => (Outcome::Failed, "error", format!("{error:#}")),
        (None, Ok(())) => (Outcome::Failed, "error", "Nothing was changed.".into()),
    };
    write(state, |store| {
        store.record(Entry {
            actor: Actor::App,
            kind: Kind::Action,
            source: "profiles".into(),
            action: decision.action.into(),
            outcome,
            result: name.into(),
            detail,
        })
    });
}

/// Records a privacy setting that the user changed in the browser.
pub fn record_privacy_change(state: &Path, change: &Change) -> Result<()> {
    open(state)?.record(Entry {
        actor: Actor::App,
        kind: Kind::Action,
        source: "privacy".into(),
        action: change.action().into(),
        outcome: Outcome::Completed,
        result: change.result(),
        detail: change.detail(),
    })
}

fn write(state: &Path, record: impl FnOnce(&Store) -> Result<()>) {
    if let Err(error) = open(state).and_then(|store| record(&store)) {
        eprintln!("Stainless updater: cannot record this operation: {error:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    #[test]
    fn records_decisions_but_not_reads() {
        let current = || Ok(Status::new("current", "No newer preview is available."));
        for read in ["status", "mirrors", "activity", "unknown"] {
            assert!(entry(read, &current()).is_none(), "{read}");
        }
        let (checked, routine) = entry("check", &current()).unwrap();
        assert!(routine);
        assert_eq!(checked.kind, Kind::Decision);
        assert_eq!(
            (checked.result.as_str(), checked.detail.as_str()),
            ("current", "No newer preview is available.")
        );
        let refused = Err(anyhow!("wrong signature").context("Cannot update"));
        let (refused, routine) = entry("install", &refused).unwrap();
        assert!(!routine);
        assert_eq!(refused.outcome, Outcome::Failed);
        assert_eq!(refused.detail, "Cannot update: wrong signature");
    }
}
