//! Events as OpenTelemetry log records, in the JSON form of OTLP/HTTP 1.x.

use crate::bundle::Environment;
use crate::event::Outcome;
use crate::store::Store;
use anyhow::{Result, ensure};
use serde_json::{Value, json};

/// Returns the request body and the number of events in it. Evidence is never included.
pub fn logs(store: &Store, environment: &Environment) -> Result<(Value, usize)> {
    let events = store.read()?;
    ensure!(!events.is_empty(), "Nothing has been recorded yet");
    let mut redactor = store.redactor("otlp")?;
    let mut records = Vec::new();
    for event in &events {
        let (severity, name) = match event.outcome {
            Outcome::Completed => (9, "INFO"),
            Outcome::Failed => (17, "ERROR"),
        };
        let time = format!("{}000000000", event.time);
        records.push(json!({
            "timeUnixNano": time,
            "observedTimeUnixNano": time,
            "severityNumber": severity,
            "severityText": name,
            "eventName": format!("stainless.{}.{}", event.source, event.action),
            "body": {"stringValue": redactor.text(&event.detail)},
            "attributes": attributes(&[
                ("stainless.sequence", event.sequence.to_string()),
                ("stainless.actor", word(event.actor)?),
                ("stainless.kind", word(event.kind)?),
                ("stainless.result", event.result.clone()),
                ("stainless.hash", event.hash.clone()),
            ]),
        }));
    }
    let count = records.len();
    let body = json!({"resourceLogs": [{
        "resource": {"attributes": attributes(&[
            ("service.name", "stainless".into()),
            ("service.version", environment.stainless.clone()),
            ("os.type", "darwin".into()),
            ("os.version", environment.macos.clone()),
        ])},
        "scopeLogs": [{
            "scope": {"name": "stainless-audit", "version": env!("CARGO_PKG_VERSION")},
            "logRecords": records,
        }],
    }]});
    Ok((body, count))
}

fn attributes(pairs: &[(&str, String)]) -> Value {
    pairs
        .iter()
        .map(|(key, value)| json!({"key": key, "value": {"stringValue": value}}))
        .collect()
}

fn word(value: impl serde::Serialize) -> Result<String> {
    Ok(serde_json::to_value(value)?
        .as_str()
        .unwrap_or_default()
        .into())
}
