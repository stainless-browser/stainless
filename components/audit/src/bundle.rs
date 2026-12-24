//! One file with events, evidence and the proof that belongs to them, for another person or
//! another Mac. Opening a bundle checks and summarizes it; nothing in it is unpacked or run.

use crate::adapters::clean;
use crate::crypto::{Recipient, fill, from_hex, hex, open_once, seal_once, sha256, verify};
use crate::event::{Event, EvidenceKind, EvidenceRef, check, lines};
use crate::redact::Finding;
use crate::store::{Checkpoint, Store};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use zeroize::Zeroizing;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub const MAX_BYTES: u64 = 512 * 1024 * 1024;
const MAX_JSON_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FILES: usize = 10_000;
const MAX_RECIPIENTS: usize = 20;
const DOMAIN: &str = "stainless-audit-bundle-v1\n";
const ENCRYPTED: &[u8] = b"stainless-encrypted-bundle-v1\n";
const MANIFEST: &str = "manifest.json";
const SIGNATURE: &str = "signature.json";
const EVENTS: &str = "events.jsonl";

/// The software that made the bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    pub stainless: String,
    pub build: u64,
    pub chromium: String,
    pub macos: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Included,
    /// Left out because Stainless cannot search it for secrets.
    NotInspected,
    Missing,
    /// What is stored is not what was recorded.
    Changed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    /// The hash in the events. The file differs if newer rules hid more of it.
    pub recorded_sha256: String,
    pub kind: EvidenceKind,
    pub availability: Availability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub scope: String,
    pub environment: Environment,
    pub events_sha256: String,
    pub checkpoint: Checkpoint,
    /// Events whose text was hidden after they were sealed.
    pub redacted_events: Vec<u64>,
    pub evidence: Vec<Item>,
    /// What was hidden for this export, on top of what was hidden when it was recorded.
    pub redactions: Vec<Finding>,
    /// Whether every event since the first and all of their evidence are here.
    pub complete: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    public_key: String,
    signature: String,
}

/// A bundle whose signature, events and files all match.
pub struct Preview {
    pub public_key: String,
    pub encrypted: bool,
    pub manifest: Manifest,
    pub events: Vec<Event>,
}

/// Creates a bundle. The same events always give the same bytes, unless they are encrypted.
pub fn export(
    store: &Store,
    environment: Environment,
    include_uninspected: bool,
    recipients: &[Recipient],
) -> Result<Vec<u8>> {
    let (mut events, checkpoint) = store.snapshot()?;
    let checkpoint = checkpoint.context("Nothing has been recorded yet")?;
    let mut redactor = store.redactor("evidence")?;
    let mut redacted_events = Vec::new();
    for event in &mut events {
        let before = event.clone();
        event.detail = redactor.text(&event.detail);
        for evidence in &mut event.evidence {
            evidence.name = redactor.text(&evidence.name);
        }
        if *event != before {
            redacted_events.push(event.sequence);
        }
    }
    let mut files = BTreeMap::new();
    let mut evidence = Vec::new();
    for (_, reference) in referenced(&events) {
        let mut file_sha256 = None;
        let availability = match store.evidence(reference) {
            Ok(None) => Availability::Missing,
            Err(_) => Availability::Changed,
            Ok(Some(_)) if !reference.inspected && !include_uninspected => {
                Availability::NotInspected
            }
            Ok(Some(bytes)) => {
                let (bytes, _) = clean(reference.kind, bytes, &mut redactor)?;
                let hash = sha256(&[&bytes]);
                files.insert(format!("evidence/{hash}"), bytes);
                file_sha256 = Some(hash);
                Availability::Included
            }
        };
        evidence.push(Item {
            recorded_sha256: reference.sha256.clone(),
            kind: reference.kind,
            availability,
            file_sha256,
        });
    }
    let mut text = Vec::new();
    for event in &events {
        serde_json::to_writer(&mut text, event)?;
        text.push(b'\n');
    }
    let manifest = Manifest {
        schema_version: 1,
        scope: store.scope.clone(),
        environment,
        events_sha256: sha256(&[&text]),
        checkpoint,
        redacted_events,
        complete: is_complete(&events, &evidence),
        evidence,
        redactions: redactor.findings(),
    };
    let manifest = serde_json::to_vec_pretty(&manifest)?;
    let signature = serde_json::to_vec(&Signature {
        public_key: store.keys.public_key(),
        signature: store.keys.sign(DOMAIN, &manifest),
    })?;
    files.insert(MANIFEST.into(), manifest);
    files.insert(SIGNATURE.into(), signature);
    files.insert(EVENTS.into(), text);
    let archive = pack(&files)?;
    if recipients.is_empty() {
        Ok(archive)
    } else {
        encrypt(&archive, recipients)
    }
}

/// Checks a bundle completely and returns what it says. `store` provides the key for a bundle
/// that was encrypted for this Mac.
pub fn open(store: &Store, bytes: &[u8]) -> Result<Preview> {
    ensure!(bytes.len() as u64 <= MAX_BYTES, "This bundle is too large");
    let encrypted = bytes.starts_with(ENCRYPTED);
    let decrypted;
    let archive = if encrypted {
        decrypted = decrypt(store, &bytes[ENCRYPTED.len()..])?;
        &decrypted
    } else {
        bytes
    };
    let mut files = unpack(archive)?;
    let mut take = |name: &str| {
        files
            .remove(name)
            .with_context(|| format!("This is not a Stainless bundle: it has no {name}"))
    };
    let (manifest, signature, text) = (take(MANIFEST)?, take(SIGNATURE)?, take(EVENTS)?);
    let signature: Signature =
        serde_json::from_slice(&signature).context("The bundle's signature is damaged")?;
    verify(
        &signature.public_key,
        DOMAIN,
        &manifest,
        &signature.signature,
    )
    .context("This bundle was changed")?;
    let manifest: Manifest =
        serde_json::from_slice(&manifest).context("The bundle's manifest is damaged")?;
    ensure!(manifest.schema_version == 1, "Unknown bundle version");
    ensure!(
        manifest.events_sha256 == sha256(&[&text]),
        "The bundle's events were changed"
    );
    let events = lines(&text)?;
    check(&events, &manifest.redacted_events)?;
    manifest.checkpoint.verify()?;
    manifest.checkpoint.covers(&events)?;
    ensure!(
        manifest.checkpoint.public_key == signature.public_key
            && manifest.checkpoint.scope == manifest.scope,
        "The checkpoint belongs to another log"
    );
    let named: Vec<_> = referenced(&events).into_keys().collect();
    let listed: Vec<_> = manifest
        .evidence
        .iter()
        .map(|item| item.recorded_sha256.as_str())
        .collect();
    ensure!(
        named == listed,
        "The manifest does not list the evidence that the events name"
    );
    let mut expected = BTreeSet::new();
    for item in &manifest.evidence {
        ensure!(
            item.file_sha256.is_some() == (item.availability == Availability::Included),
            "The manifest contradicts itself"
        );
        if let Some(hash) = &item.file_sha256 {
            let name = format!("evidence/{hash}");
            ensure!(
                files
                    .get(&name)
                    .is_some_and(|bytes| sha256(&[bytes]) == *hash),
                "Evidence in the bundle was changed or removed"
            );
            expected.insert(name);
        }
    }
    ensure!(
        files.keys().eq(expected.iter()),
        "The bundle holds files that its manifest does not list"
    );
    ensure!(
        manifest.complete == is_complete(&events, &manifest.evidence),
        "The manifest is wrong about what is missing"
    );
    Ok(Preview {
        public_key: signature.public_key,
        encrypted,
        manifest,
        events,
    })
}

fn referenced(events: &[Event]) -> BTreeMap<&str, &EvidenceRef> {
    events
        .iter()
        .flat_map(|event| &event.evidence)
        .map(|evidence| (evidence.sha256.as_str(), evidence))
        .collect()
}

fn is_complete(events: &[Event], evidence: &[Item]) -> bool {
    events.first().is_some_and(|event| event.sequence == 1)
        && evidence
            .iter()
            .all(|item| item.availability == Availability::Included)
}

fn pack(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>> {
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    // The default time is fixed, so it does not make bundles differ.
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default())
        .unix_permissions(0o600);
    for (name, bytes) in files {
        archive.start_file(name.as_str(), options)?;
        archive.write_all(bytes)?;
    }
    let bytes = archive.finish()?.into_inner();
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "The bundle would be too large"
    );
    Ok(bytes)
}

fn unpack(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).context("This is not a Stainless bundle")?;
    ensure!(
        archive.len() <= MAX_FILES,
        "The bundle holds too many files"
    );
    let mut files = BTreeMap::new();
    let mut left = MAX_BYTES;
    for index in 0..archive.len() {
        let file = archive.by_index(index)?;
        let name = file.name()?.into_owned();
        let limit = if name.starts_with("evidence/") {
            left
        } else {
            left.min(MAX_JSON_BYTES)
        };
        // Counted while reading: the size that an archive declares can be false.
        let mut content = Vec::new();
        file.take(limit + 1).read_to_end(&mut content)?;
        ensure!(
            content.len() as u64 <= limit,
            "The bundle's content is too large"
        );
        left -= content.len() as u64;
        ensure!(
            files.insert(name, content).is_none(),
            "The bundle holds two files with one name"
        );
    }
    Ok(files)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    /// The bundle's key, encrypted once for each recipient. It does not say who they are.
    keys: Vec<WrappedKey>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WrappedKey {
    encapsulated: String,
    wrapped: String,
}

fn encrypt(archive: &[u8], recipients: &[Recipient]) -> Result<Vec<u8>> {
    ensure!(
        recipients.len() <= MAX_RECIPIENTS,
        "Encrypt for at most {MAX_RECIPIENTS} recipients"
    );
    let mut key = Zeroizing::new([0; 32]);
    fill(key.as_mut_slice())?;
    let mut keys = Vec::new();
    for recipient in recipients {
        let (encapsulated, wrapped) = recipient.wrap_key(key.as_slice())?;
        keys.push(WrappedKey {
            encapsulated: hex(&encapsulated),
            wrapped: hex(&wrapped),
        });
    }
    let header = serde_json::to_vec(&Envelope { keys })?;
    let sealed = seal_once(key.as_slice(), &header, archive)?;
    Ok([ENCRYPTED, &header, b"\n", &sealed].concat())
}

fn decrypt(store: &Store, bytes: &[u8]) -> Result<Vec<u8>> {
    let end = bytes
        .iter()
        .take(64 * 1024)
        .position(|byte| *byte == b'\n')
        .context("The encrypted bundle is damaged")?;
    let (header, sealed) = (&bytes[..end], &bytes[end + 1..]);
    let envelope: Envelope =
        serde_json::from_slice(header).context("The encrypted bundle is damaged")?;
    ensure!(
        envelope.keys.len() <= MAX_RECIPIENTS,
        "The encrypted bundle is damaged"
    );
    for wrapped in &envelope.keys {
        let key = store.keys.unwrap_key(
            &from_hex(&wrapped.encapsulated)?,
            &from_hex(&wrapped.wrapped)?,
        );
        if let Ok(key) = key {
            return open_once(&key, header, sealed).context("This bundle was changed");
        }
    }
    bail!("This bundle is encrypted for someone else")
}
