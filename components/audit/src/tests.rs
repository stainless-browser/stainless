use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};

fn entry(detail: &str) -> Entry {
    Entry {
        source: "updater".into(),
        action: "check".into(),
        outcome: Outcome::Completed,
        result: "current".into(),
        detail: detail.into(),
    }
}

fn log_with(details: &[&str]) -> Result<(tempfile::TempDir, Log)> {
    let folder = tempfile::tempdir()?;
    let log = Log::new(folder.path(), Some(Path::new("/Users/orion")));
    for detail in details {
        log.record(entry(detail))?;
    }
    Ok((folder, log))
}

fn details(log: &Log) -> Result<Vec<String>> {
    Ok(log.read()?.into_iter().map(|event| event.detail).collect())
}

fn refusal(bytes: &[u8]) -> String {
    format!("{:#}", parse(bytes).unwrap_err())
}

#[test]
fn records_redacted_private_events_in_order() -> Result<()> {
    let (folder, log) = log_with(&["one", "in /Users/orion/x with ghp_synthetic"])?;
    assert_eq!(details(&log)?, ["one", "in ~/x with [hidden]"]);
    let mode = fs::metadata(log.path())?.permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(fs::read_dir(folder.path())?.count(), 2);
    Ok(())
}

#[test]
fn simultaneous_writers_keep_one_intact_chain() -> Result<()> {
    let (folder, log) = log_with(&[])?;
    std::thread::scope(|scope| {
        for writer in 0..4 {
            let folder = folder.path();
            scope.spawn(move || {
                let log = Log::new(folder, None);
                for number in 0..10 {
                    log.record(entry(&format!("{writer}-{number}"))).unwrap();
                }
            });
        }
    });
    assert_eq!(log.read()?.len(), 40);
    Ok(())
}

#[test]
fn a_held_lock_is_an_error_instead_of_a_hang() -> Result<()> {
    let (_folder, log) = log_with(&["one"])?;
    let held = log.lock()?;
    assert!(log.record(entry("two")).is_err());
    drop(held);
    assert_eq!(details(&log)?, ["one"]);
    Ok(())
}

#[test]
fn an_empty_folder_has_no_events() -> Result<()> {
    let (_folder, log) = log_with(&[])?;
    assert!(log.read()?.is_empty());
    Ok(())
}

#[test]
fn only_changes_are_kept_for_routine_operations() -> Result<()> {
    let (_folder, log) = log_with(&[])?;
    for detail in ["a", "a", "b", "b", "a"] {
        log.record_change(entry(detail))?;
        log.record_change(Entry {
            action: "reconcile".into(),
            ..entry("idle")
        })?;
    }
    assert_eq!(details(&log)?, ["a", "idle", "b", "a"]);
    Ok(())
}

#[test]
fn every_kind_of_change_is_detected() -> Result<()> {
    let (_folder, log) = log_with(&["one", "two", "three"])?;
    let text = fs::read_to_string(log.path())?;
    let lines: Vec<_> = text.lines().collect();
    let join = |lines: &[&str]| (lines.join("\n") + "\n").into_bytes();
    assert_eq!(parse(text.as_bytes())?.len(), 3);

    let edited = text.replace("two", "2");
    assert!(refusal(edited.as_bytes()).contains("Line 2 was changed"));
    let spaced = text.replacen("{\"schema", "{ \"schema", 1);
    assert!(refusal(spaced.as_bytes()).contains("Line 1 was changed"));
    let extended = text.replacen("\"source\"", "\"extra\":1,\"source\"", 1);
    assert!(refusal(extended.as_bytes()).contains("Line 1 is not a valid event"));
    assert!(refusal(&join(&[lines[0], lines[2]])).contains("missing or out of order"));
    assert!(refusal(&join(&[lines[1], lines[0], lines[2]])).contains("missing or out of order"));
    assert!(refusal(&join(&lines[1..])).contains("does not account for"));
    assert!(refusal(&text.as_bytes()[..text.len() - 9]).contains("incomplete"));
    assert!(refusal(b"\n").contains("not a valid event"));

    // A resealed event no longer fits the one after it.
    let mut event: Event = serde_json::from_str(lines[1])?;
    event.detail = "2".into();
    event.hash = event.expected_hash()?;
    let resealed = serde_json::to_string(&event)?;
    assert!(refusal(&join(&[lines[0], &resealed, lines[2]])).contains("before line 3"));
    Ok(())
}

#[test]
fn a_damaged_log_is_kept_and_a_new_one_says_so() -> Result<()> {
    let (folder, log) = log_with(&["one", "two"])?;
    let mut torn = fs::read(log.path())?;
    torn.truncate(torn.len() - 5);
    fs::write(log.path(), &torn)?;
    assert!(log.read().is_err());
    log.record(entry("three"))?;

    let events = log.read()?;
    assert_eq!(events.len(), 2);
    assert_eq!(
        (events[0].action.as_str(), events[0].outcome),
        ("restart", Outcome::Failed)
    );
    assert!(events[0].detail.contains("incomplete"));
    assert_eq!(events[1].detail, "three");
    let kept: Vec<_> = fs::read_dir(folder.path())?
        .map(|entry| entry.unwrap().path())
        .filter(|path| *path != log.path() && !path.ends_with(LOCK_NAME))
        .collect();
    assert_eq!(kept.len(), 1);
    assert!(
        events[0]
            .detail
            .contains(kept[0].file_name().unwrap().to_str().unwrap())
    );
    assert_eq!(fs::read(&kept[0])?, torn);
    Ok(())
}

#[test]
fn a_full_log_drops_its_older_half_and_says_so() -> Result<()> {
    let (_folder, mut log) = log_with(&[])?;
    log.max_bytes = 4096;
    for number in 1..=60 {
        log.record(entry(&format!("event {number}")))?;
        assert!(fs::metadata(log.path())?.len() <= 4096);
        let events = log.read()?;
        assert!(
            events
                .iter()
                .any(|event| event.detail == format!("event {number}"))
        );
    }
    let events = log.read()?;
    let first = events[0].sequence;
    assert!(first > 1);
    let removed = events
        .iter()
        .filter_map(|event| event.removed_through)
        .max();
    assert_eq!(removed, Some(first - 1));

    // Deleting more than the log admits to is noticed.
    let text = fs::read_to_string(log.path())?;
    let (_, rest) = text.split_once('\n').unwrap();
    assert!(refusal(rest.as_bytes()).contains("does not account for"));
    Ok(())
}

#[test]
fn a_log_that_is_too_large_is_set_aside() -> Result<()> {
    let (_folder, log) = log_with(&["one"])?;
    fs::write(log.path(), vec![b' '; 2 * MAX_BYTES as usize + 1])?;
    log.record(entry("two"))?;
    let events = log.read()?;
    assert_eq!(events[0].action, "restart");
    assert!(events[0].detail.contains("too large"));
    Ok(())
}

#[test]
fn a_linked_log_is_never_followed() -> Result<()> {
    let (folder, log) = log_with(&[])?;
    let target = folder.path().join("other");
    fs::write(&target, "unrelated")?;
    symlink(&target, log.path())?;
    assert!(log.read().is_err());
    assert!(log.record(entry("one")).is_err());
    assert_eq!(fs::read_to_string(target)?, "unrelated");
    Ok(())
}
