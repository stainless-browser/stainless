use crate::Status;
use anyhow::Result;
use stainless_audit::{Entry, Log, Outcome};
use stainless_profiles::native::Decision;
use std::path::{Path, PathBuf};

const MAX_SHOWN: usize = 200;

fn log(state: &Path) -> Log {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    Log::new(state, home.as_deref())
}

/// Records what an operation decided. A log that cannot be written must not stop updates.
pub fn record(state: &Path, operation: &str, result: &Result<Status>) {
    let routine = match operation {
        "check" | "reconcile" => true,
        "authorize" | "forget" | "import" | "install" | "set-mirrors" => false,
        // Reading something decides nothing, and an unknown name is not an operation.
        _ => return,
    };
    let entry = match result {
        Ok(status) => Entry {
            source: "updater".into(),
            action: operation.into(),
            outcome: Outcome::Completed,
            result: status.state.clone(),
            detail: match &status.version {
                Some(version) => format!("{version}: {}", status.message),
                None => status.message.clone(),
            },
        },
        Err(error) => Entry {
            source: "updater".into(),
            action: operation.into(),
            outcome: Outcome::Failed,
            result: "error".into(),
            detail: format!("{error:#}"),
        },
    };
    let log = log(state);
    warn(if routine {
        log.record_change(entry)
    } else {
        log.record(entry)
    });
}

/// Records a change to managed profiles, which happened if it was committed, even when the
/// helper then failed to report it.
pub fn record_profile_change(state: &Path, decision: &Decision, result: &Result<()>) {
    let (outcome, name, detail) = match (&decision.committed, result) {
        (Some(detail), _) => (Outcome::Completed, "committed", detail.clone()),
        (None, Err(error)) => (Outcome::Failed, "error", format!("{error:#}")),
        (None, Ok(())) => (Outcome::Failed, "error", "Nothing was changed.".into()),
    };
    warn(log(state).record(Entry {
        source: "profiles".into(),
        action: decision.action.into(),
        outcome,
        result: name.into(),
        detail,
    }));
}

fn warn(written: Result<()>) {
    if let Err(error) = written {
        eprintln!("Stainless updater: cannot record this operation: {error:#}");
    }
}

pub fn report(state: &Path) -> Result<Status> {
    let mut events = match log(state).read() {
        Ok(events) => events,
        // Shown in place of the list. The next recorded operation sets the file aside.
        Err(error) => {
            let mut status = Status::new("history", format!("{error:#}"));
            status.events = Some(Vec::new());
            return Ok(status);
        }
    };
    let mut message = match (events.first(), events.last()) {
        (Some(first), Some(last)) if first.sequence == 1 => {
            format!("{} events, all intact.", last.sequence)
        }
        (Some(first), Some(last)) => format!(
            "Events {} to {}, all intact. Older events were deleted to limit the size.",
            first.sequence, last.sequence
        ),
        _ => "Nothing has been recorded yet.".into(),
    };
    if events.len() > MAX_SHOWN {
        events.drain(..events.len() - MAX_SHOWN);
        message.push_str(&format!(" The newest {MAX_SHOWN} are listed."));
    }
    let mut status = Status::new("history", message);
    status.events = Some(events);
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    #[test]
    fn records_decisions_but_not_reads_or_repeated_checks() -> Result<()> {
        let state = tempfile::tempdir()?;
        let current = || Ok(Status::new("current", "No newer preview is available."));
        for _ in 0..3 {
            record(state.path(), "check", &current());
            record(state.path(), "reconcile", &Ok(Status::new("idle", "Idle.")));
            record(state.path(), "status", &current());
            record(state.path(), "history", &current());
        }
        let refused = Err(anyhow!("wrong signature").context("Cannot check for updates"));
        record(state.path(), "check", &refused);
        record(state.path(), "check", &current());
        for _ in 0..2 {
            record(
                state.path(),
                "install",
                &Err(anyhow!("Quit Stainless first")),
            );
        }
        let status = report(state.path())?;
        let events: Vec<_> = status
            .events
            .unwrap()
            .into_iter()
            .map(|event| (event.action, event.result, event.detail))
            .collect();
        let expected = [
            ("check", "current", "No newer preview is available."),
            ("reconcile", "idle", "Idle."),
            (
                "check",
                "error",
                "Cannot check for updates: wrong signature",
            ),
            ("check", "current", "No newer preview is available."),
            ("install", "error", "Quit Stainless first"),
            ("install", "error", "Quit Stainless first"),
        ]
        .map(|(action, result, detail)| (action.into(), result.into(), detail.into()));
        assert_eq!(events, expected);
        assert_eq!(status.message, "6 events, all intact.");
        Ok(())
    }

    #[test]
    fn a_changed_log_is_reported_instead_of_listed() -> Result<()> {
        let state = tempfile::tempdir()?;
        record(
            state.path(),
            "install",
            &Ok(Status::new("installed", "Done.")),
        );
        let path = state.path().join(stainless_audit::FILE_NAME);
        let text = std::fs::read_to_string(&path)?.replace("Done", "None");
        std::fs::write(&path, text)?;
        let status = report(state.path())?;
        assert!(status.message.contains("changed after it was written"));
        assert!(status.events.unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn a_long_history_lists_the_newest_events() -> Result<()> {
        let state = tempfile::tempdir()?;
        for number in 0..MAX_SHOWN + 2 {
            record(state.path(), "install", &Err(anyhow!("try {number}")));
        }
        let status = report(state.path())?;
        let events = status.events.unwrap();
        assert_eq!(events.len(), MAX_SHOWN);
        assert_eq!(events[0].detail, "try 2");
        assert!(status.message.starts_with("202 events, all intact."));
        Ok(())
    }
}
