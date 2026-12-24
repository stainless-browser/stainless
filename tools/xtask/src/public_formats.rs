//! Keeps the published schemas in `docs/schemas` in step with what the app reads.

use serde_json::Value;
use stainless_release::UpdateFeed;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const FORMATS: [&str; 5] = [
    "audit-bundle-v1",
    "audit-event-v1",
    "keymap-v1",
    "settings-v1",
    "update-feed-v1",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(path: &str) -> Value {
    serde_json::from_slice(&fs::read(root().join(path)).unwrap()).unwrap()
}

fn schema(format: &str) -> Value {
    read_json(&format!("docs/schemas/{format}.schema.json"))
}

fn cases(format: &str, group: &str) -> serde_json::Map<String, Value> {
    let cases = read_json(&format!("tests/fixtures/public-formats/{format}.json"));
    let cases = cases[group].as_object().unwrap().clone();
    assert!(!cases.is_empty(), "{format}: {group}");
    cases
}

fn validator(format: &str) -> jsonschema::Validator {
    let schema = schema(format);
    jsonschema::meta::validate(&schema).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

/// The lines of one Chromium source file that the patch stack adds and does not remove again.
fn patched_lines(file: &str) -> Vec<String> {
    let mut patches: Vec<_> = fs::read_dir(root().join("chromium/patches"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "patch")
        })
        .collect();
    patches.sort();
    let mut lines: Vec<String> = Vec::new();
    for patch in patches {
        let patch = fs::read_to_string(patch).unwrap();
        let mut selected = false;
        for line in patch.lines() {
            if line.starts_with("diff --git ") {
                selected = line.ends_with(&format!("/{file}"));
            } else if !selected || line.starts_with("+++") || line.starts_with("---") {
            } else if let Some(added) = line.strip_prefix('+') {
                lines.push(added.trim().to_owned());
            } else if let Some(removed) = line.strip_prefix('-')
                && let Some(index) = lines.iter().position(|line| line == removed.trim())
            {
                lines.remove(index);
            }
        }
    }
    assert!(!lines.is_empty(), "No patch adds {file}");
    lines
}

fn strings(values: &Value) -> BTreeSet<String> {
    values
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn schemas_agree_with_the_conformance_cases() {
    for format in FORMATS {
        let validator = validator(format);
        for group in ["valid", "rejected_only_by_the_app"] {
            for (name, document) in cases(format, group) {
                let errors: Vec<_> = validator
                    .iter_errors(&document)
                    .map(|error| format!("{}: {error}", error.instance_path()))
                    .collect();
                assert!(errors.is_empty(), "{format}: {name}: {errors:?}");
            }
        }
        for (name, document) in cases(format, "invalid") {
            assert!(!validator.is_valid(&document), "{format}: {name}");
        }
    }
}

#[test]
fn updater_agrees_with_the_update_feed_cases() {
    let accepts = |document: &Value| {
        serde_json::from_value::<UpdateFeed>(document.clone())
            .is_ok_and(|feed| feed.validate().is_ok())
    };
    for (name, document) in cases("update-feed-v1", "valid") {
        assert!(accepts(&document), "{name}");
    }
    for group in ["invalid", "rejected_only_by_the_app"] {
        for (name, document) in cases("update-feed-v1", group) {
            assert!(!accepts(&document), "{name}");
        }
    }
}

#[test]
fn audit_log_agrees_with_its_cases_and_the_guides_example() {
    let accepts = |document: Value| {
        serde_json::from_value::<stainless_audit::Event>(document).is_ok_and(|event| {
            let line = serde_json::to_string(&event).unwrap() + "\n";
            stainless_audit::parse(line.as_bytes()).is_ok()
        })
    };
    for (name, document) in cases("audit-event-v1", "valid") {
        // One line on its own is a whole log only if it starts one or explains the gap.
        assert!(accepts(document), "{name}");
    }
    for group in ["invalid", "rejected_only_by_the_app"] {
        for (name, document) in cases("audit-event-v1", group) {
            assert!(!accepts(document), "{name}");
        }
    }
    let page = fs::read_to_string(root().join("docs/audit-log.md")).unwrap();
    let line = page
        .lines()
        .find(|line| line.starts_with(r#"{"schema_version""#))
        .unwrap();
    assert_eq!(
        stainless_audit::parse(format!("{line}\n").as_bytes())
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn bundles_agree_with_the_manifest_cases() {
    let accepts = |document: Value| {
        serde_json::from_value::<stainless_audit::bundle::Manifest>(document).is_ok_and(
            |manifest| manifest.schema_version == 1 && manifest.checkpoint.verify().is_ok(),
        )
    };
    for (name, document) in cases("audit-bundle-v1", "valid") {
        assert!(accepts(document), "{name}");
    }
    for group in ["invalid", "rejected_only_by_the_app"] {
        for (name, document) in cases("audit-bundle-v1", group) {
            assert!(!accepts(document), "{name}");
        }
    }
}

#[test]
fn keymap_schema_lists_the_browsers_actions() {
    let actions: BTreeSet<_> = patched_lines("stainless_browser_actions.h")
        .iter()
        .filter(|line| line.starts_with("BrowserAction{"))
        .map(|line| line.split('"').nth(1).unwrap().to_owned())
        .collect();
    assert_eq!(
        strings(&schema("keymap-v1")["$defs"]["action"]["enum"]),
        actions
    );
}

#[test]
fn settings_schema_lists_the_browsers_settings_and_values() {
    // `{"id", pref, ...` starts a setting, `{"name", 5, ...` is one of its choices.
    let mut settings = BTreeSet::new();
    let mut choices = BTreeSet::new();
    let mut ranges = BTreeMap::new();
    let mut last = String::new();
    for line in patched_lines("stainless_settings_transfer.cc") {
        if let Some((name, rest)) = line
            .strip_prefix("{\"")
            .and_then(|line| line.split_once('"'))
        {
            let rest = rest.trim_start_matches([',', ' ']);
            if rest.starts_with(|first: char| first.is_ascii_digit()) {
                choices.insert(name.to_owned());
            } else {
                name.clone_into(&mut last);
                settings.insert(name.to_owned());
            }
        }
        if let Some((_, range)) = line.split_once("{}, ") {
            ranges.insert(last.clone(), range.trim_end_matches("},").to_owned());
        }
    }

    let schema = schema("settings-v1");
    let mut documented = BTreeSet::new();
    let mut documented_choices = BTreeSet::new();
    let mut documented_ranges = BTreeMap::new();
    for record in schema["$defs"]["records"]["items"]["oneOf"]
        .as_array()
        .unwrap()
    {
        let id = record["prefixItems"][0]["const"].as_str().unwrap();
        let value = &record["prefixItems"][1];
        documented.insert(id.to_owned());
        if value["enum"].is_array() {
            documented_choices.extend(strings(&value["enum"]));
        } else if value["type"] == "integer" {
            documented_ranges.insert(
                id.to_owned(),
                format!("{}, {}", value["minimum"], value["maximum"]),
            );
        }
    }
    assert_eq!(documented, settings);
    assert_eq!(documented_choices, choices);
    assert_eq!(documented_ranges, ranges);
}

#[test]
fn documented_examples_are_valid() {
    for (format, page) in [
        ("audit-event-v1", "docs/audit-log.md"),
        ("keymap-v1", "docs/keymaps.md"),
        ("settings-v1", "docs/settings-transfer.md"),
    ] {
        let page = fs::read_to_string(root().join(page)).unwrap();
        let example = page
            .split_once("```json\n")
            .and_then(|(_, rest)| rest.split_once("```"))
            .unwrap()
            .0;
        assert!(validator(format).is_valid(&serde_json::from_str(example).unwrap()));
    }
}
