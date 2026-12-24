//! What the user can do with the audit log. See docs/audit-log.md.

use crate::Status;
use anyhow::{Context, Result, ensure};
use reqwest::blocking::Client;
use reqwest::header::CONTENT_TYPE;
use serde::Deserialize;
use stainless_audit::bundle::{self, Availability, Environment};
use stainless_audit::{
    Actor, Attachment, Entry, EvidenceKind, Finding, Kind, Level, Outcome, Recipient, Store, otlp,
};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::{Host, Url};

const MAX_REQUEST_BYTES: u64 = 16 * 1024;
const MAX_ATTACHMENT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SHOWN: usize = 200;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Show {},
    Attach {
        path: PathBuf,
    },
    Export {
        path: PathBuf,
        recipients: Vec<String>,
        /// Pictures and other files that Stainless cannot search for secrets.
        include_uninspected: bool,
    },
    Open {
        path: PathBuf,
    },
    Send {
        endpoint: Url,
    },
    Configure {
        level: Level,
        keep_days: u32,
    },
    Erase {
        confirmed: bool,
    },
    Recipient {},
}

impl Request {
    pub fn read(input: impl Read) -> Result<Self> {
        let mut bytes = Vec::new();
        input.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_REQUEST_BYTES,
            "The activity request is too large"
        );
        serde_json::from_slice(&bytes).context("Invalid activity request")
    }
}

pub fn perform(store: &Store, request: Request, environment: Environment) -> Result<Status> {
    match request {
        Request::Show {} => show(store),
        Request::Attach { path } => attach(store, &path),
        Request::Export {
            path,
            recipients,
            include_uninspected,
        } => {
            let result = export(store, &path, &recipients, include_uninspected, environment);
            record(store, "export", &result)?;
            result
        }
        Request::Open { path } => open(store, &path),
        Request::Send { endpoint } => {
            let result = send(store, &endpoint, &environment);
            record(store, "send", &result)?;
            result
        }
        Request::Configure { level, keep_days } => {
            let mut settings = store.settings().unwrap_or_default();
            settings.level = level;
            settings.keep_days = keep_days;
            store.configure(settings)?;
            Ok(Status::new("configured", "Recording settings saved."))
        }
        Request::Erase { confirmed } => {
            ensure!(confirmed, "Erasing the history needs confirmation");
            store.erase()?;
            Ok(Status::new("erased", "The activity history was erased."))
        }
        Request::Recipient {} => Ok(Status::new("recipient", store.recipient()?.to_string())),
    }
}

/// Leaving with data is a decision worth recording, whether it worked or not.
fn record(store: &Store, action: &str, result: &Result<Status>) -> Result<()> {
    let (outcome, name, detail) = match result {
        Ok(status) => (
            Outcome::Completed,
            status.state.clone(),
            status.message.clone(),
        ),
        Err(error) => (Outcome::Failed, "error".into(), format!("{error:#}")),
    };
    store.record(user_entry(action, outcome, name, detail))
}

fn user_entry(action: &str, outcome: Outcome, result: String, detail: String) -> Entry {
    Entry {
        actor: Actor::App,
        kind: Kind::Action,
        source: "user".into(),
        action: action.into(),
        outcome,
        result,
        detail,
    }
}

fn show(store: &Store) -> Result<Status> {
    let mut events = match store.read() {
        Ok(events) => events,
        // Shown in place of the list. The next recorded operation sets the log aside.
        Err(error) => {
            let mut status = Status::new("history", format!("{error:#}"));
            status.events = Some(Vec::new());
            status.recording = Some(store.settings().unwrap_or_default());
            return Ok(status);
        }
    };
    let mut message = match (events.first(), events.last()) {
        (Some(first), Some(last)) if first.sequence == 1 => {
            format!("{} events, all intact.", last.sequence)
        }
        (Some(first), Some(last)) => format!(
            "Events {} to {}, all intact. Older events were deleted, as the limits require.",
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
    status.recording = Some(store.settings()?);
    Ok(status)
}

fn attach(store: &Store, path: &Path) -> Result<Status> {
    let bytes = read_file(path, MAX_ATTACHMENT_BYTES)?;
    let name = path
        .file_name()
        .context("Choose a file")?
        .to_string_lossy()
        .into_owned();
    let kind = evidence_kind(path, &bytes);
    let findings = store.attach(
        user_entry(
            "attach",
            Outcome::Completed,
            "attached".into(),
            format!("Attached {name}."),
        ),
        vec![Attachment { kind, name, bytes }],
    )?;
    let message = if matches!(kind, EvidenceKind::Screenshot | EvidenceKind::Video) {
        "Attached. Stainless cannot search this file for secrets, so exports leave it out unless you include it.".into()
    } else {
        format!("Attached. {}", hidden(&findings))
    };
    Ok(Status::new("attached", message))
}

fn evidence_kind(path: &Path, bytes: &[u8]) -> EvidenceKind {
    let extension = path
        .extension()
        .map(|extension| extension.to_string_lossy().to_ascii_lowercase());
    match extension.as_deref() {
        Some("har") => EvidenceKind::Har,
        Some("png" | "jpg" | "jpeg" | "gif" | "webp" | "heic" | "tiff") => EvidenceKind::Screenshot,
        Some("mov" | "mp4" | "m4v" | "webm") => EvidenceKind::Video,
        Some("html" | "htm" | "xhtml") => EvidenceKind::Dom,
        Some("log") => EvidenceKind::Console,
        Some("json") => match serde_json::from_slice::<serde_json::Value>(bytes) {
            Ok(value) if value["log"]["entries"].is_array() => EvidenceKind::Har,
            Ok(value) if value["traceEvents"].is_array() => EvidenceKind::Trace,
            _ => EvidenceKind::State,
        },
        _ => EvidenceKind::File,
    }
}

fn export(
    store: &Store,
    path: &Path,
    recipients: &[String],
    include_uninspected: bool,
    environment: Environment,
) -> Result<Status> {
    let recipients: Vec<_> = recipients
        .iter()
        .map(|recipient| Recipient::parse(recipient))
        .collect::<Result<_>>()?;
    ensure!(path.is_absolute(), "Choose where to save the bundle");
    let bundle = bundle::export(store, environment, include_uninspected, &recipients)?;
    let folder = path.parent().context("Choose where to save the bundle")?;
    // The temporary file is private, and replaces the target only when it is complete.
    let mut file =
        tempfile::NamedTempFile::new_in(folder).context("Cannot write to this folder")?;
    file.write_all(&bundle)?;
    file.as_file().sync_all()?;
    file.persist(path).context("Cannot save the bundle")?;
    Ok(Status::new(
        "exported",
        match recipients.len() {
            0 => "Exported a signed bundle. It is not encrypted.".into(),
            1 => "Exported a signed bundle, encrypted for 1 recipient.".into(),
            count => format!("Exported a signed bundle, encrypted for {count} recipients."),
        },
    ))
}

fn open(store: &Store, path: &Path) -> Result<Status> {
    let preview = bundle::open(store, &read_file(path, bundle::MAX_BYTES)?)?;
    let manifest = &preview.manifest;
    let own = preview.public_key == store.public_key();
    let mut lines = vec![
        format!(
            "Intact: no event or file was changed since it was signed by {}.",
            if own {
                "this Mac".into()
            } else {
                format!(
                    "the key {}. Ask the sender whether that is theirs",
                    preview.public_key
                )
            }
        ),
        format!(
            "Made with Stainless {} (Chromium {}) on macOS {}.",
            manifest.environment.stainless,
            manifest.environment.chromium,
            manifest.environment.macos
        ),
    ];
    if preview.encrypted {
        lines.push("It was encrypted for you.".into());
    }
    if manifest.complete {
        lines.push("It holds every event and all evidence.".into());
    } else {
        lines.push("It is not complete.".into());
        if let Some(first) = preview.events.first().filter(|event| event.sequence > 1) {
            lines.push(format!("Events before {} were deleted.", first.sequence));
        }
        for (availability, reason) in [
            (Availability::Missing, "missing"),
            (Availability::Changed, "damaged on the sender's Mac"),
            (
                Availability::NotInspected,
                "left out because Stainless cannot search them for secrets",
            ),
        ] {
            let count = manifest
                .evidence
                .iter()
                .filter(|item| item.availability == availability)
                .count();
            if count > 0 {
                lines.push(format!("Evidence files {reason}: {count}."));
            }
        }
    }
    if !manifest.redactions.is_empty() {
        lines.push(hidden(&manifest.redactions));
    }
    let mut status = Status::new("preview", lines.join(" "));
    let skipped = preview.events.len().saturating_sub(MAX_SHOWN);
    status.events = Some(preview.events.into_iter().skip(skipped).collect());
    Ok(status)
}

fn send(store: &Store, endpoint: &Url, environment: &Environment) -> Result<Status> {
    let local = match endpoint.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    ensure!(
        endpoint.scheme() == "https" || (endpoint.scheme() == "http" && local),
        "Use an HTTPS address, or HTTP on this Mac"
    );
    ensure!(
        endpoint.username().is_empty() && endpoint.password().is_none(),
        "The address must not hold a name or password"
    );
    let (body, count) = otlp::logs(store, environment)?;
    let response = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .user_agent("Stainless-Audit/1")
        .build()?
        .post(endpoint.clone())
        .header(CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&body)?)
        .send()
        .context("Cannot reach the OpenTelemetry collector")?;
    ensure!(
        response.status().is_success(),
        "The OpenTelemetry collector answered {}",
        response.status()
    );
    Ok(Status::new(
        "sent",
        format!(
            "Sent {count} events without evidence to {}.",
            endpoint.host_str().unwrap_or_default()
        ),
    ))
}

fn hidden(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "Nothing sensitive was found.".into();
    }
    let parts: Vec<_> = findings
        .iter()
        .map(|finding| format!("{} ({})", finding.reason, finding.count))
        .collect();
    format!("Hidden: {}.", parts.join(", "))
}

fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(path.is_absolute(), "The file needs a full path");
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .context("Cannot open this file")?;
    ensure!(file.metadata()?.is_file(), "Choose a file");
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "This file is too large");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use stainless_audit::Secret;
    use std::fs;
    use std::net::TcpListener;

    fn store(folder: &Path) -> Result<Store> {
        Store::open(folder, "app", None, &Secret::generate()?)
    }

    fn run(store: &Store, request: Value) -> Result<Status> {
        let environment = Environment {
            stainless: "0.1.0-preview.99".into(),
            build: 99,
            chromium: "157.0.1.2".into(),
            macos: "27.0".into(),
        };
        let request = Request::read(serde_json::to_vec(&request)?.as_slice())?;
        perform(store, request, environment)
    }

    #[test]
    fn attaches_exports_and_opens_what_was_recorded() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let (mine, theirs) = (folder.path().join("mine"), folder.path().join("theirs"));
        let (mine, theirs) = (store(&mine)?, store(&theirs)?);
        let page = folder.path().join("page.json");
        fs::write(&page, r#"{"password":"synthetic-secret","color":"red"}"#)?;
        let attached = run(&mine, json!({"operation": "attach", "path": page}))?;
        assert_eq!(
            attached.message,
            "Attached. Hidden: field whose name says that it is secret (1)."
        );
        let picture = folder.path().join("a.png");
        fs::write(&picture, b"\x89PNG synthetic")?;
        run(&mine, json!({"operation": "attach", "path": picture}))?;

        let friend = run(&theirs, json!({"operation": "recipient"}))?.message;
        let path = folder.path().join("report.stainless-bundle");
        let export = json!({
            "operation": "export", "path": path,
            "recipients": [friend], "include_uninspected": false
        });
        run(&mine, export)?;
        let open = json!({"operation": "open", "path": path});
        assert!(run(&mine, open.clone()).is_err());
        let preview = run(&theirs, open)?;
        for part in [
            "Intact",
            "the key",
            "encrypted for you",
            "cannot search them for secrets: 1",
        ] {
            assert!(
                preview.message.contains(part),
                "{part}: {}",
                preview.message
            );
        }
        assert_eq!(preview.events.unwrap().len(), 2);
        let history = run(&mine, json!({"operation": "show"}))?;
        let events = history.events.unwrap();
        let actions: Vec<_> = events.iter().map(|event| event.action.as_str()).collect();
        assert_eq!(actions, ["attach", "attach", "export"]);
        assert!(history.recording.is_some());
        Ok(())
    }

    #[test]
    fn sends_only_to_https_or_this_mac() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let store = store(&folder.path().join("audit"))?;
        run(
            &store,
            json!({"operation": "configure", "level": "timeline", "keep_days": 30}),
        )?;
        for endpoint in [
            "http://collector.example.test/v1/logs",
            "ftp://localhost/v1/logs",
            "https://user:pass@collector.example.test/v1/logs",
        ] {
            let request = json!({"operation": "send", "endpoint": endpoint});
            assert!(run(&store, request).is_err(), "{endpoint}");
        }
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = format!("http://{}/v1/logs", listener.local_addr()?);
        let collector = std::thread::spawn(move || -> Result<String> {
            let (mut stream, _) = listener.accept()?;
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            // The body is the last part, and ends with the last bracket of its JSON.
            while !request.ends_with(b"]}") {
                let length = stream.read(&mut buffer)?;
                ensure!(length > 0, "The request ended early");
                request.extend_from_slice(&buffer[..length]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            Ok(String::from_utf8(request)?)
        });
        let sent = run(&store, json!({"operation": "send", "endpoint": endpoint}))?;
        let request = collector.join().unwrap()?;
        assert!(request.starts_with("POST /v1/logs"));
        assert!(request.contains("resourceLogs"));
        assert_eq!(sent.message, "Sent 4 events without evidence to 127.0.0.1.");
        Ok(())
    }

    #[test]
    fn a_long_history_lists_the_newest_events_and_erasing_needs_a_yes() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let store = store(&folder.path().join("audit"))?;
        assert_eq!(show(&store)?.message, "Nothing has been recorded yet.");
        for number in 0..MAX_SHOWN + 2 {
            let entry = user_entry("try", Outcome::Failed, "error".into(), number.to_string());
            store.record(entry)?;
        }
        let status = show(&store)?;
        let events = status.events.unwrap();
        assert_eq!((events.len(), events[0].detail.as_str()), (MAX_SHOWN, "2"));
        assert!(status.message.starts_with("202 events, all intact."));
        assert!(run(&store, json!({"operation": "erase", "confirmed": false})).is_err());
        run(&store, json!({"operation": "erase", "confirmed": true}))?;
        assert_eq!(show(&store)?.message, "1 events, all intact.");
        fs::write(folder.path().join("audit/events.log"), "changed\n")?;
        let damaged = show(&store)?;
        assert!(damaged.message.contains("damaged or was changed"));
        assert!(damaged.events.unwrap().is_empty());
        Ok(())
    }
}
