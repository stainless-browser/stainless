use super::*;
use crate::bundle::{Availability, Environment};
use crate::store::Limits;
use anyhow::Result;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const PNG: &[u8] = b"\x89PNG synthetic picture";

fn entry(detail: &str) -> Entry {
    Entry {
        actor: Actor::App,
        kind: Kind::Action,
        source: "test".into(),
        action: "do".into(),
        outcome: Outcome::Completed,
        result: "done".into(),
        detail: detail.into(),
    }
}

fn secret(byte: u8) -> Secret {
    Secret::from_hex(&format!("{byte:02x}").repeat(32)).unwrap()
}

fn open(folder: &Path) -> Result<Store> {
    Store::open(folder, "app", Some(Path::new("/Users/orion")), &secret(7))
}

fn store_with(details: &[&str]) -> Result<(TempDir, Store)> {
    let folder = tempfile::tempdir()?;
    let store = open(folder.path())?;
    for detail in details {
        store.record(entry(detail))?;
    }
    Ok((folder, store))
}

fn details(store: &Store) -> Result<Vec<String>> {
    Ok(store
        .read()?
        .into_iter()
        .map(|event| event.detail)
        .collect())
}

fn attachment(kind: EvidenceKind, name: &str, bytes: &[u8]) -> Vec<Attachment> {
    vec![Attachment {
        kind,
        name: name.into(),
        bytes: bytes.into(),
    }]
}

fn environment() -> Environment {
    Environment {
        stainless: "0.1.0-preview.99".into(),
        build: 99,
        chromium: "157.0.1.2".into(),
        macos: "27.0".into(),
    }
}

fn redactor(rules: &Value) -> Result<Redactor> {
    Redactor::new(
        &serde_json::from_value(rules.clone())?,
        "evidence",
        Some(Path::new("/Users/orion")),
    )
}

#[test]
fn events_are_encrypted_and_read_back_in_order() -> Result<()> {
    let (folder, store) = store_with(&["synthetic one", "synthetic two"])?;
    assert_eq!(details(&store)?, ["synthetic one", "synthetic two"]);
    assert_eq!(details(&open(folder.path())?)?.len(), 2);
    for file in ["events.log", "checkpoint.json"] {
        assert!(!fs::read_to_string(folder.path().join(file))?.contains("synthetic"));
    }
    let other = Store::open(folder.path(), "app", None, &secret(8))?;
    assert!(other.read().is_err());
    let scope = Store::open(folder.path(), "profile", None, &secret(7))?;
    assert!(scope.read().is_err());
    Ok(())
}

#[test]
fn every_change_to_the_log_is_detected() -> Result<()> {
    let (folder, store) = store_with(&["one", "two", "three"])?;
    let path = folder.path().join("events.log");
    let text = fs::read_to_string(&path)?;
    let lines: Vec<_> = text.lines().collect();
    let changed = text.replacen("2 ", "2 AAAA", 1);
    for (name, damaged) in [
        ("edited", changed),
        (
            "removed from the end",
            format!("{}\n{}\n", lines[0], lines[1]),
        ),
        (
            "removed from the middle",
            format!("{}\n{}\n", lines[0], lines[2]),
        ),
        (
            "reordered",
            format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]),
        ),
        ("renumbered", text.replacen("3 ", "4 ", 1)),
        ("cut short", text.trim_end().into()),
        ("emptied", String::new()),
    ] {
        fs::write(&path, damaged)?;
        assert!(store.read().is_err(), "{name}");
    }
    fs::write(&path, &text)?;
    assert_eq!(store.read()?.len(), 3);
    fs::remove_file(folder.path().join("checkpoint.json"))?;
    assert!(store.read().is_err());
    Ok(())
}

#[test]
fn an_event_after_the_checkpoint_survives_a_crash() -> Result<()> {
    let (folder, store) = store_with(&["one"])?;
    let checkpoint = folder.path().join("checkpoint.json");
    let old = fs::read(&checkpoint)?;
    store.record(entry("two"))?;
    fs::write(&checkpoint, old)?;
    assert_eq!(details(&store)?, ["one", "two"]);
    store.record(entry("three"))?;
    assert_eq!(store.read()?.len(), 3);
    Ok(())
}

#[test]
fn a_damaged_log_is_kept_and_a_new_one_says_why() -> Result<()> {
    let (folder, store) = store_with(&["one", "two"])?;
    fs::write(folder.path().join("events.log"), "damaged\n")?;
    store.record(entry("three"))?;
    let events = store.read()?;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].outcome, Outcome::Failed);
    let kept = events[0]
        .detail
        .split_whitespace()
        .last()
        .unwrap()
        .trim_end_matches('.');
    assert_eq!(
        fs::read_to_string(folder.path().join(kept).join("events.log"))?,
        "damaged\n"
    );
    Ok(())
}

#[test]
fn simultaneous_writers_keep_one_intact_chain() -> Result<()> {
    let folder = tempfile::tempdir()?;
    std::thread::scope(|scope| {
        for writer in 0..4 {
            let folder = folder.path();
            scope.spawn(move || {
                let store = open(folder).unwrap();
                for number in 0..5 {
                    store.record(entry(&format!("{writer}-{number}"))).unwrap();
                }
            });
        }
    });
    assert_eq!(open(folder.path())?.read()?.len(), 20);
    Ok(())
}

#[test]
fn a_held_lock_is_an_error_instead_of_a_hang() -> Result<()> {
    let (folder, store) = store_with(&["one"])?;
    let held = fs::File::open(folder.path().join("audit.lock"))?;
    fs2::FileExt::lock_exclusive(&held)?;
    assert!(store.record(entry("two")).is_err());
    fs2::FileExt::unlock(&held)?;
    assert_eq!(details(&store)?, ["one"]);
    Ok(())
}

#[test]
fn full_logs_lose_the_oldest_events_and_say_so() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let store = open(folder.path())?.with_limits(Limits {
        log_bytes: 6000,
        evidence_bytes: 1000,
    });
    for number in 0..30 {
        store.record(entry(&format!("event {number}")))?;
    }
    let events = store.read()?;
    assert!(events[0].sequence > 1);
    assert!(events.iter().any(|event| event.removed_through.is_some()));
    assert!(fs::metadata(folder.path().join("events.log"))?.len() <= 6000);
    Ok(())
}

#[test]
fn evidence_is_stored_once_and_leaves_with_its_event() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let store = open(folder.path())?.with_limits(Limits {
        log_bytes: 1 << 20,
        evidence_bytes: 100,
    });
    let files = || {
        fs::read_dir(folder.path().join("evidence"))
            .unwrap()
            .count()
    };
    let text = |character: &str| character.repeat(60).into_bytes();
    for _ in 0..2 {
        store.attach(
            entry("a"),
            attachment(EvidenceKind::File, "a.txt", &text("a")),
        )?;
    }
    assert_eq!(files(), 1);
    let reference = store.read()?[0].evidence[0].clone();
    assert_eq!(store.evidence(&reference)?, Some(text("a")));

    store.attach(
        entry("b"),
        attachment(EvidenceKind::File, "b.txt", &text("b")),
    )?;
    assert_eq!(files(), 1);
    assert_eq!(store.evidence(&reference)?, None);
    let events = store.read()?;
    assert_eq!(events[0].detail, "b");
    assert_eq!(events[1].removed_through, Some(2));
    assert!(
        store
            .attach(
                entry("c"),
                attachment(EvidenceKind::File, "c", &[b'c'; 101])
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn old_events_are_deleted_by_age() -> Result<()> {
    let (folder, store) = store_with(&[])?;
    // Three events from 1970, sealed with the store's own key.
    let mut chain: Vec<Event> = Vec::new();
    for detail in ["one", "two", "three"] {
        let event = Event::after(chain.last(), entry(detail), Vec::new(), None, 100)?;
        chain.push(event);
    }
    store.replace_for_test(&chain)?;
    store.record(entry("today"))?;
    let events = store.read()?;
    assert_eq!(events[0].detail, "today");
    assert_eq!(events[1].removed_through, Some(3));

    store.replace_for_test(&chain)?;
    store.configure(Settings {
        keep_days: 0,
        ..Settings::default()
    })?;
    assert_eq!(store.read()?.len(), 4);
    store.erase()?;
    assert_eq!(store.read()?.len(), 1);
    assert_eq!(store.settings()?.keep_days, 0);
    assert!(folder.path().join("evidence").is_dir());
    Ok(())
}

#[test]
fn levels_choose_observations_and_video_but_never_drop_decisions() -> Result<()> {
    let everything = [
        (Actor::App, Kind::Decision, Outcome::Completed),
        (Actor::Agent, Kind::Action, Outcome::Completed),
        (Actor::Agent, Kind::Observation, Outcome::Completed),
        (Actor::Agent, Kind::Observation, Outcome::Failed),
        (Actor::Human, Kind::Observation, Outcome::Completed),
        (Actor::Human, Kind::Action, Outcome::Failed),
    ];
    for (level, expected, video) in [
        (Level::ActionsAndErrors, 3, false),
        (Level::Timeline, 4, false),
        (Level::FullSession, 4, true),
    ] {
        let (_folder, store) = store_with(&[])?;
        store.configure(Settings {
            level,
            ..Settings::default()
        })?;
        for (actor, kind, outcome) in everything {
            store.record(Entry {
                actor,
                kind,
                outcome,
                ..entry("x")
            })?;
        }
        assert_eq!(store.read()?.len(), expected + 1, "{level:?}");
        let clip = attachment(EvidenceKind::Video, "clip.mov", b"synthetic");
        assert_eq!(store.attach(entry("clip"), clip).is_ok(), video);
    }
    Ok(())
}

#[test]
fn text_loses_secrets_and_keeps_its_meaning() -> Result<()> {
    for (text, expected) in [
        ("No newer preview.", "No newer preview."),
        (
            "sent ghp_synthetic123 to",
            "sent [hidden:github-token:1] to",
        ),
        (
            "x=github_pat_synthetic, next",
            "x=[hidden:github-token:1], next",
        ),
        (
            "Authorization: Bearer abc.def end",
            "Authorization: Bearer [hidden:authorization:1] end",
        ),
        (
            "authorization: basic dXNlcg== end",
            "authorization: basic [hidden:authorization:1] end",
        ),
        ("Basic settings, no bearer", "Basic settings, no bearer"),
        (
            "password=hunter22&user=a token: hunter22",
            "password=[hidden:assignment:1]&user=a token: [hidden:assignment:1]",
        ),
        (
            "failed (https://user:pass@mirror.example.test/a?key=1#x): 404",
            "failed (https://mirror.example.test/a): 404",
        ),
        (
            "Downloaded from https://mirror.example.test/stainless/.",
            "Downloaded from https://mirror.example.test/stainless/.",
        ),
        ("odd https://[broken", "odd [hidden:url-unreadable:1]"),
        (
            "Cannot read /Users/orion/Library/x.json",
            "Cannot read ~/Library/x.json",
        ),
        (
            "card 4111 1111 1111 1111, order 4111 1111 1111 1112",
            "card [hidden:payment-card:1], order 4111 1111 1111 1112",
        ),
        (
            "-----BEGIN PRIVATE KEY-----\nc3ludGg=\n-----END PRIVATE KEY----- after",
            "[hidden:private-key:1] after",
        ),
        ("mail orion@example.test now", "mail [hidden:email:1] now"),
    ] {
        let mut redactor = redactor(&json!({}))?;
        let hidden = redactor.text(text);
        assert_eq!(hidden, expected, "{text}");
        assert_eq!(redactor.text(&hidden), hidden, "twice: {text}");
    }
    Ok(())
}

#[test]
fn own_rules_and_exceptions_apply_and_findings_hold_no_values() -> Result<()> {
    let rules = json!({
        "rules": [{"id": "badge", "reason": "badge number", "pattern": "BADGE-([0-9]+)"}],
        "exceptions": [{"rule": "email", "source": "evidence", "because": "synthetic"}]
    });
    let mut redactor = redactor(&rules)?;
    assert_eq!(
        redactor.text("BADGE-123 BADGE-456 BADGE-123 a@example.test"),
        "BADGE-[hidden:badge:1] BADGE-[hidden:badge:2] BADGE-[hidden:badge:1] a@example.test"
    );
    let findings = redactor.findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(
        (findings[0].reason.as_str(), findings[0].count),
        ("badge number", 3)
    );
    assert!(!serde_json::to_string(&findings)?.contains("123"));

    for invalid in [
        json!({"rules": [{"id": "x", "reason": "", "pattern": "("}]}),
        json!({"rules": [{"id": "x", "reason": "", "pattern": "a*"}]}),
        json!({"rules": [{"id": "email", "reason": "", "pattern": "a"}]}),
        json!({"exceptions": [{"rule": "none", "source": "evidence", "because": ""}]}),
    ] {
        assert!(super::tests::redactor(&invalid).is_err(), "{invalid}");
    }
    Ok(())
}

fn har() -> Value {
    json!({"log": {"version": "1.2", "entries": [{
        "request": {
            "method": "POST",
            "url": "https://api.example.test/orders?key=SECRET-1",
            "headers": [
                {"name": "Accept", "value": "application/json"},
                {"name": "X-Internal", "value": "SECRET-2"}
            ],
            "cookies": [{"name": "sid", "value": "SECRET-3"}],
            "queryString": [{"name": "key", "value": "SECRET-1"}],
            "postData": {"mimeType": "application/json", "text": "{\"password\":\"SECRET-4\",\"item\":\"tea\"}"}
        },
        "response": {
            "status": 201,
            "headers": [{"name": "Set-Cookie", "value": "sid=SECRET-3"}],
            "cookies": [],
            "content": {"size": 9, "mimeType": "text/plain", "text": "SECRET-5"}
        },
        "_webSocketMessages": [{"type": "send", "data": "SECRET-6"}]
    }, {
        "response": {"content": {"encoding": "base64", "text": "U0VDUkVU"}}
    }]}})
}

#[test]
fn har_files_keep_their_structure_without_values() -> Result<()> {
    let bytes = serde_json::to_vec(&har())?;
    let (cleaned, inspected) =
        adapters::clean(EvidenceKind::Har, bytes.clone(), &mut redactor(&json!({}))?)?;
    let text = String::from_utf8(cleaned.clone())?;
    assert!(
        inspected && !text.contains("SECRET") && !text.contains("U0VDUkVU"),
        "{text}"
    );
    let cleaned: Value = serde_json::from_slice(&cleaned)?;
    let request = &cleaned["log"]["entries"][0]["request"];
    assert_eq!(request["url"], "https://api.example.test/orders");
    assert_eq!(request["headers"][0]["value"], "application/json");
    assert_eq!(request["headers"][1]["name"], "X-Internal");

    // Bodies stay for replay only on request, and still lose what is named a secret.
    let bodies = json!({"exceptions": [
        {"rule": "http-body", "source": "evidence", "because": "replay"}
    ]});
    let (cleaned, _) = adapters::clean(EvidenceKind::Har, bytes, &mut redactor(&bodies)?)?;
    let text = String::from_utf8(cleaned)?;
    assert!(text.contains("tea") && text.contains("SECRET-5"), "{text}");
    assert!(
        !text.contains("SECRET-4") && !text.contains("U0VDUkVU"),
        "{text}"
    );

    for invalid in ["{}", "not json", "[]"] {
        let mut redactor = redactor(&json!({}))?;
        assert!(adapters::clean(EvidenceKind::Har, invalid.into(), &mut redactor).is_err());
    }
    Ok(())
}

#[test]
fn traces_and_state_lose_secrets_and_pictures() -> Result<()> {
    let trace = json!({"traceEvents": [{"name": "ResourceSendRequest", "ts": 12, "args": {
        "data": {"url": "https://example.test/?q=SECRET", "headers": {"x-key": "SECRET"}},
        "snapshot": "SECRET".repeat(200)
    }}]});
    let (cleaned, _) = adapters::clean(
        EvidenceKind::Trace,
        serde_json::to_vec(&trace)?,
        &mut redactor(&json!({}))?,
    )?;
    let text = String::from_utf8(cleaned)?;
    assert!(
        !text.contains("SECRET") && text.contains("\"ts\":12"),
        "{text}"
    );

    let state = json!({
        "max_tokens": 100,
        "accessToken": "SECRET",
        "nested": [{"name": "api-key", "value": "SECRET"}, {"name": "color", "value": "red"}],
        "credentials": {"user": "SECRET"}
    });
    let (cleaned, _) = adapters::clean(
        EvidenceKind::State,
        serde_json::to_vec(&state)?,
        &mut redactor(&json!({}))?,
    )?;
    let text = String::from_utf8(cleaned)?;
    assert!(!text.contains("SECRET"), "{text}");
    assert!(text.contains("100") && text.contains("red"), "{text}");
    Ok(())
}

fn store_with_evidence() -> Result<(TempDir, Store)> {
    let (folder, store) = store_with(&["one"])?;
    let findings = store.attach(
        entry("capture"),
        attachment(EvidenceKind::Har, "a.har", &serde_json::to_vec(&har())?),
    )?;
    assert!(findings.iter().any(|finding| finding.rule == "http-body"));
    store.attach(
        entry("picture"),
        attachment(EvidenceKind::Screenshot, "a.png", PNG),
    )?;
    Ok((folder, store))
}

#[test]
fn bundles_are_reproducible_and_say_what_is_left_out() -> Result<()> {
    let (folder, store) = store_with_evidence()?;
    let bundle = bundle::export(&store, environment(), false, &[])?;
    assert_eq!(bundle, bundle::export(&store, environment(), false, &[])?);
    let preview = bundle::open(&store, &bundle)?;
    let availability = |preview: &bundle::Preview, kind: EvidenceKind| {
        let mut items = preview.manifest.evidence.iter();
        items.find(|item| item.kind == kind).unwrap().availability
    };
    assert_eq!(preview.events, store.read()?);
    assert_eq!(preview.public_key, store.public_key());
    assert!(!preview.encrypted && !preview.manifest.complete);
    assert_eq!(
        availability(&preview, EvidenceKind::Har),
        Availability::Included
    );
    assert_eq!(
        availability(&preview, EvidenceKind::Screenshot),
        Availability::NotInspected
    );
    let everything = bundle::export(&store, environment(), true, &[])?;
    assert!(bundle::open(&store, &everything)?.manifest.complete);

    for file in fs::read_dir(folder.path().join("evidence"))? {
        fs::write(file?.path(), "changed")?;
    }
    let damaged = bundle::open(&store, &bundle::export(&store, environment(), true, &[])?)?;
    assert_eq!(
        availability(&damaged, EvidenceKind::Har),
        Availability::Changed
    );
    fs::remove_dir_all(folder.path().join("evidence"))?;
    let missing = bundle::open(&store, &bundle::export(&store, environment(), true, &[])?)?;
    assert_eq!(
        availability(&missing, EvidenceKind::Har),
        Availability::Missing
    );
    Ok(())
}

#[test]
fn rules_added_later_apply_to_exports() -> Result<()> {
    let (folder, store) = store_with(&["project ORCHID started"])?;
    store.attach(
        entry("notes"),
        attachment(EvidenceKind::File, "notes.txt", b"about ORCHID"),
    )?;
    fs::write(
        folder.path().join("detection.json"),
        r#"{"rules":[{"id":"project","reason":"project name","pattern":"ORCHID"}]}"#,
    )?;
    let bundle = bundle::export(&store, environment(), false, &[])?;
    let preview = bundle::open(&store, &bundle)?;
    assert_eq!(preview.manifest.redacted_events, [1]);
    assert_eq!(
        preview.events[0].detail,
        "project [hidden:project:1] started"
    );
    assert_eq!(preview.manifest.redactions[0].count, 2);
    let item = &preview.manifest.evidence[0];
    assert_ne!(item.file_sha256.as_ref(), Some(&item.recorded_sha256));
    Ok(())
}

/// Rebuilds a bundle after changing its files.
fn edit(bundle: &[u8], change: impl Fn(&str, Vec<u8>) -> Option<Vec<u8>>) -> Result<Vec<u8>> {
    use std::io::{Cursor, Read, Write};
    let mut source = zip::ZipArchive::new(Cursor::new(bundle))?;
    let mut target = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for index in 0..source.len() {
        let mut file = source.by_index(index)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let name = file.name()?.into_owned();
        if let Some(bytes) = change(&name, bytes) {
            target.start_file(name, zip::write::SimpleFileOptions::default())?;
            target.write_all(&bytes)?;
        }
    }
    Ok(target.finish()?.into_inner())
}

#[test]
fn changed_bundles_are_refused() -> Result<()> {
    let (_folder, store) = store_with_evidence()?;
    let bundle = bundle::export(&store, environment(), false, &[])?;
    assert!(bundle::open(&store, &edit(&bundle, |_, bytes| Some(bytes))?).is_ok());
    for part in [
        "manifest.json",
        "signature.json",
        "events.jsonl",
        "evidence/",
    ] {
        let changed = edit(&bundle, |name, mut bytes| {
            if name.starts_with(part) {
                let middle = bytes.len() / 2;
                bytes[middle] ^= 1;
            }
            Some(bytes)
        })?;
        assert!(bundle::open(&store, &changed).is_err(), "changed {part}");
        let removed = edit(&bundle, |name, bytes| {
            (!name.starts_with(part)).then_some(bytes)
        })?;
        assert!(bundle::open(&store, &removed).is_err(), "removed {part}");
    }
    assert!(bundle::open(&store, b"not a bundle").is_err());
    Ok(())
}

#[test]
fn encrypted_bundles_open_only_for_their_recipients() -> Result<()> {
    let (_folder, store) = store_with(&["synthetic"])?;
    let folders = [tempfile::tempdir()?, tempfile::tempdir()?];
    let friend = Store::open(folders[0].path(), "app", None, &secret(8))?;
    let stranger = Store::open(folders[1].path(), "app", None, &secret(9))?;
    let recipient = Recipient::parse(&friend.recipient()?.to_string())?;
    let mut bundle = bundle::export(
        &store,
        environment(),
        false,
        &[store.recipient()?, recipient],
    )?;
    for reader in [&store, &friend] {
        let preview = bundle::open(reader, &bundle)?;
        assert!(preview.encrypted);
        assert_eq!(preview.events[0].detail, "synthetic");
    }
    assert!(bundle::open(&stranger, &bundle).is_err());
    let last = bundle.len() - 1;
    bundle[last] ^= 1;
    assert!(bundle::open(&friend, &bundle).is_err());
    assert!(Recipient::parse("stainless-recipient-12").is_err());
    Ok(())
}

#[test]
fn otlp_records_carry_events_without_evidence() -> Result<()> {
    let (_folder, store) = store_with_evidence()?;
    let (body, count) = otlp::logs(&store, &environment())?;
    assert_eq!(count, 3);
    let records = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"];
    assert_eq!(records[0]["body"]["stringValue"], "one");
    assert_eq!(records[0]["eventName"], "stainless.test.do");
    assert!(records[0]["timeUnixNano"].as_str().unwrap().len() == 19);
    assert!(!body.to_string().contains("a.har"));
    Ok(())
}

/// Uses a Keychain file of its own, never the user's.
#[test]
fn the_keychain_keeps_one_secret_for_each_scope() -> Result<()> {
    let home = tempfile::tempdir()?;
    let keychain = Keychain::login(home.path());
    assert!(keychain.load("app")?.is_none());
    assert!(keychain.load_or_create("app").is_err());
    let _file = keychain::TestKeychain::new(home.path());
    let secret = keychain.load_or_create("app")?;
    assert_eq!(*keychain.load_or_create("app")?.hex(), *secret.hex());
    assert_ne!(*keychain.load_or_create("profile")?.hex(), *secret.hex());
    // An item that no program may read without a question.
    keychain.add("asks", "synthetic", "")?;
    assert!(keychain.contains("asks")?);
    assert!(keychain.add("bad", "quo\"te", "").is_err());
    Ok(())
}
