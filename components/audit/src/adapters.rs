//! Turns files from other tools into evidence that is safe to store.

use crate::event::EvidenceKind;
use crate::redact::{BODY, Redactor};
use anyhow::{Context, Result, ensure};
use serde_json::Value;

/// Hides sensitive data. The second value is false if the content could not be searched.
pub fn clean(
    kind: EvidenceKind,
    bytes: Vec<u8>,
    redactor: &mut Redactor,
) -> Result<(Vec<u8>, bool)> {
    match kind {
        EvidenceKind::Har => Ok((har(&bytes, redactor)?, true)),
        EvidenceKind::Trace => Ok((trace(&bytes, redactor)?, true)),
        EvidenceKind::Screenshot | EvidenceKind::Video => Ok((bytes, false)),
        EvidenceKind::Console | EvidenceKind::Dom | EvidenceKind::State | EvidenceKind::File => {
            match std::str::from_utf8(&bytes) {
                Ok(text) if !text.contains('\0') => {
                    Ok((redactor.document(text)?.into_bytes(), true))
                }
                _ => Ok((bytes, false)),
            }
        }
    }
}

/// The HTTP Archive format, as DevTools saves it.
fn har(bytes: &[u8], redactor: &mut Redactor) -> Result<Vec<u8>> {
    let mut document: Value = serde_json::from_slice(bytes).context("This is not a HAR file")?;
    let entries = document
        .pointer_mut("/log/entries")
        .and_then(Value::as_array_mut)
        .context("This HAR file lists no requests")?;
    for entry in entries {
        for (place, field) in [
            ("/request/postData", "text"),
            ("/request/postData", "params"),
            ("/response/content", "text"),
        ] {
            let Some(body) = entry.pointer_mut(place) else {
                continue;
            };
            let encoded = body.get("encoding").is_some();
            let Some(value) = body.get_mut(field) else {
                continue;
            };
            match value {
                // Encoded content cannot be searched, so no exception applies to it.
                Value::String(text) if encoded => *text = "[hidden:encoded-body]".into(),
                Value::String(text) if redactor.allows(BODY.0) => {
                    *text = redactor.document(text)?;
                }
                other => redactor.hide_value(BODY, other),
            }
        }
        if let Some(messages) = entry
            .get_mut("_webSocketMessages")
            .and_then(Value::as_array_mut)
        {
            for data in messages
                .iter_mut()
                .filter_map(|message| message.get_mut("data"))
            {
                redactor.hide_value(BODY, data);
            }
        }
    }
    redactor.json(&mut document);
    Ok(serde_json::to_vec(&document)?)
}

/// The Trace Event format of Chromium's performance tools.
fn trace(bytes: &[u8], redactor: &mut Redactor) -> Result<Vec<u8>> {
    let mut document: Value = serde_json::from_slice(bytes).context("This is not a trace file")?;
    ensure!(
        document.is_array() || document["traceEvents"].is_array(),
        "This trace file has no events"
    );
    redactor.json(&mut document);
    Ok(serde_json::to_vec(&document)?)
}
