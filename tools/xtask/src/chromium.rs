use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use stainless_profiles::files::write_json;
use stainless_release::{MAX_METADATA_BYTES, is_hex};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Chromium Dash lists releases newest first by time, and an older milestone's respin can
// follow the current milestone's release, so the check reads several and takes the highest.
const METADATA_URL: &str =
    "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Mac&num=20";

/// Compares the pin with verified official Mac Stable evidence. With `report`, every verified
/// comparison is also written as JSON before a pin that is not current fails the check, so a
/// monitor can tell an outdated pin from unavailable evidence, which writes nothing.
pub(super) fn check(version: &str, revision: &str, report: Option<&Path>) -> Result<()> {
    let checked_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    eprintln!("Official Mac Stable check (Unix seconds {checked_at}): {METADATA_URL}");
    let client = Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()?;
    let latest = StableRelease::from_metadata(&download(&client, METADATA_URL)?)?;
    let source_url = format!(
        "https://chromium.googlesource.com/chromium/src/+/{}/chrome/VERSION?format=TEXT",
        latest.hashes.chromium
    );
    eprintln!(
        "Pinned: {version} ({revision}); official Mac Stable: {} ({}).\nSource: {source_url}",
        latest.version, latest.hashes.chromium
    );
    let encoded = download(&client, &source_url)?;
    let source = STANDARD
        .decode(encoded.trim_ascii())
        .context("Official Chromium source VERSION is not valid base64")?;
    latest.check_source_version(
        std::str::from_utf8(&source).context("Official Chromium source VERSION is not UTF-8")?,
    )?;
    let state = latest.compare_pin(version, revision)?;
    if let Some(path) = report {
        write_json(
            path,
            &Report {
                schema_version: 1,
                checked_at,
                state,
                pinned: Pin { version, revision },
                official: Pin {
                    version: &latest.version,
                    revision: &latest.hashes.chromium,
                },
                metadata_url: METADATA_URL,
                source_url: &source_url,
            },
        )
        .with_context(|| format!("Cannot write the status report: {}", path.display()))?;
    }
    latest.require(state, version, revision)?;
    println!("Pinned Chromium matches verified official Mac Stable: {version} ({revision})");
    Ok(())
}

fn download(client: &Client, url: &str) -> Result<Vec<u8>> {
    let response = client
        .get(url)
        .send()
        .with_context(|| format!("Official Chromium evidence unavailable: {url}"))?
        .error_for_status()
        .with_context(|| format!("Official Chromium evidence returned an HTTP error: {url}"))?;
    let mut bytes = Vec::new();
    response
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("Official Chromium evidence download was interrupted")?;
    ensure!(
        bytes.len() as u64 <= MAX_METADATA_BYTES,
        "Official Chromium evidence exceeds the size limit"
    );
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PinState {
    Current,
    Superseded,
    Ahead,
    Inconsistent,
}

#[derive(Serialize)]
struct Pin<'a> {
    version: &'a str,
    revision: &'a str,
}

#[derive(Serialize)]
struct Report<'a> {
    schema_version: u32,
    checked_at: u64,
    state: PinState,
    pinned: Pin<'a>,
    official: Pin<'a>,
    metadata_url: &'a str,
    source_url: &'a str,
}

#[derive(Debug, Deserialize)]
struct StableRelease {
    channel: String,
    platform: String,
    version: String,
    hashes: Hashes,
}

#[derive(Debug, Deserialize)]
struct Hashes {
    chromium: String,
}

impl StableRelease {
    fn from_metadata(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() as u64 <= MAX_METADATA_BYTES,
            "Official Chromium release metadata exceeds the size limit"
        );
        let releases: Vec<Self> = serde_json::from_slice(bytes)
            .context("Malformed official Chromium release metadata")?;
        let mut newest: Option<([u32; 4], Self)> = None;
        for release in releases {
            ensure!(
                release.channel == "Stable" && release.platform == "Mac",
                "Official metadata did not identify Mac Stable"
            );
            let version = version_components(&release.version)?;
            ensure!(
                is_hex(&release.hashes.chromium, 40),
                "Official Mac Stable revision must be a full lowercase hexadecimal hash"
            );
            match &newest {
                Some((highest, _)) if version < *highest => {}
                Some((highest, kept)) if version == *highest => ensure!(
                    release.hashes.chromium == kept.hashes.chromium,
                    "Official metadata lists two revisions for Mac Stable {}",
                    release.version
                ),
                _ => newest = Some((version, release)),
            }
        }
        newest
            .map(|(_, release)| release)
            .context("Official Mac Stable release metadata is empty")
    }

    fn check_source_version(&self, source: &str) -> Result<()> {
        let names = ["MAJOR", "MINOR", "BUILD", "PATCH"];
        let mut fields = BTreeMap::new();
        for line in source.lines() {
            let (name, value) = line
                .split_once('=')
                .context("Malformed official Chromium source VERSION")?;
            ensure!(
                names.contains(&name) && fields.insert(name, value).is_none(),
                "Unknown or duplicate official Chromium source VERSION field"
            );
        }
        let source_version = names
            .iter()
            .map(|name| {
                fields
                    .get(name)
                    .copied()
                    .context("Incomplete official Chromium source VERSION")
            })
            .collect::<Result<Vec<_>>>()?
            .join(".");
        ensure!(
            version_components(&source_version)? == version_components(&self.version)?,
            "Official Chromium source VERSION {source_version} disagrees with Mac Stable metadata {}",
            self.version
        );
        Ok(())
    }

    fn compare_pin(&self, version: &str, revision: &str) -> Result<PinState> {
        ensure!(is_hex(revision, 40), "Invalid pinned Chromium revision");
        let pinned = version_components(version)?;
        let latest = version_components(&self.version)?;
        Ok(match pinned.cmp(&latest) {
            Ordering::Less => PinState::Superseded,
            Ordering::Greater => PinState::Ahead,
            Ordering::Equal if revision == self.hashes.chromium => PinState::Current,
            Ordering::Equal => PinState::Inconsistent,
        })
    }

    fn require(&self, state: PinState, version: &str, revision: &str) -> Result<()> {
        match state {
            PinState::Current => Ok(()),
            PinState::Superseded => bail!(
                "Pinned Chromium {version} ({revision}) is superseded by official Mac Stable {} ({}). Rebase and review upstream security fixes before release",
                self.version,
                self.hashes.chromium
            ),
            PinState::Ahead => bail!(
                "Pinned Chromium {version} ({revision}) is newer than official Mac Stable {} ({}). Resolve the upstream provenance discrepancy before release; do not downgrade the pin",
                self.version,
                self.hashes.chromium
            ),
            PinState::Inconsistent => bail!(
                "Chromium {} has inconsistent provenance: pinned revision {revision}, official Mac Stable revision {}. Resolve before release",
                self.version,
                self.hashes.chromium
            ),
        }
    }

    #[cfg(test)]
    fn check_pin(&self, version: &str, revision: &str) -> Result<()> {
        self.require(self.compare_pin(version, revision)?, version, revision)
    }
}

fn version_components(version: &str) -> Result<[u32; 4]> {
    let parts: Vec<_> = version.split('.').collect();
    ensure!(
        parts.len() == 4
            && parts
                .iter()
                .all(|part| { !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()) }),
        "Chromium version must contain four numeric components"
    );
    let mut result = [0; 4];
    for (index, part) in parts.iter().enumerate() {
        result[index] = part
            .parse()
            .context("Chromium version component overflow")?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!([{
            "channel": "Stable",
            "platform": "Mac",
            "version": "158.0.8127.18",
            "hashes": { "chromium": "a".repeat(40) }
        }]))
        .unwrap()
    }

    #[test]
    fn compares_the_complete_pin_and_refuses_to_downgrade_a_newer_baseline() {
        let release = StableRelease::from_metadata(&metadata()).unwrap();
        release.check_pin("158.0.8127.18", &"a".repeat(40)).unwrap();
        let newer = release
            .check_pin("159.0.9000.1", &"b".repeat(40))
            .unwrap_err()
            .to_string();
        assert!(newer.contains("newer than official Mac Stable"), "{newer}");
        assert!(newer.contains("do not downgrade"), "{newer}");
        let older = release
            .check_pin("158.0.8127.9", &"b".repeat(40))
            .unwrap_err()
            .to_string();
        assert!(older.contains("superseded"), "{older}");
        assert!(release.check_pin("158.0.8127.17", &"a".repeat(40)).is_err());
        let mismatch = release
            .check_pin("158.0.8127.18", &"b".repeat(40))
            .unwrap_err()
            .to_string();
        assert!(mismatch.contains("inconsistent provenance"), "{mismatch}");
    }

    #[test]
    fn takes_the_highest_version_when_an_older_milestone_was_released_later() {
        let entry = |version: &str, revision: &str| {
            serde_json::json!({
                "channel": "Stable", "platform": "Mac", "version": version,
                "hashes": { "chromium": revision.repeat(40) }
            })
        };
        let listed = |entries: Vec<serde_json::Value>| {
            StableRelease::from_metadata(&serde_json::to_vec(&entries).unwrap())
        };
        let release = listed(vec![
            entry("159.0.8154.113", "a"),
            entry("160.0.8195.45", "b"),
            entry("160.0.8195.45", "b"),
            entry("160.0.8195.9", "c"),
        ])
        .unwrap();
        assert_eq!(release.version, "160.0.8195.45");
        assert_eq!(release.hashes.chromium, "b".repeat(40));
        assert_eq!(
            release
                .compare_pin("160.0.8195.19", &"d".repeat(40))
                .unwrap(),
            PinState::Superseded
        );
        let conflict = listed(vec![
            entry("160.0.8195.45", "b"),
            entry("160.0.8195.45", "c"),
        ])
        .unwrap_err()
        .to_string();
        assert!(conflict.contains("two revisions"), "{conflict}");
        assert!(listed(vec![entry("160.0.8195.45", "b"), entry("159.0.8154", "a")]).is_err());
    }

    #[test]
    fn reports_each_pin_state_in_the_monitor_format() {
        let release = StableRelease::from_metadata(&metadata()).unwrap();
        let (same, other) = ("a".repeat(40), "b".repeat(40));
        for (version, revision, state, name) in [
            ("158.0.8127.18", &same, PinState::Current, "current"),
            ("158.0.8127.9", &other, PinState::Superseded, "superseded"),
            ("159.0.9000.1", &other, PinState::Ahead, "ahead"),
            (
                "158.0.8127.18",
                &other,
                PinState::Inconsistent,
                "inconsistent",
            ),
        ] {
            assert_eq!(release.compare_pin(version, revision).unwrap(), state);
            assert_eq!(serde_json::to_value(state).unwrap(), name);
        }
        assert!(release.compare_pin("158.0.8127.18", "short").is_err());
    }

    #[test]
    fn requires_a_complete_unambiguous_official_source_version() {
        let release = StableRelease::from_metadata(&metadata()).unwrap();
        release
            .check_source_version("MAJOR=158\nMINOR=0\nBUILD=8127\nPATCH=18\n")
            .unwrap();
        for source in [
            "MAJOR=158\nMINOR=0\nBUILD=8127\nPATCH=19\n",
            "MAJOR=158\nMINOR=0\nBUILD=8127\n",
            "MAJOR=158\nMINOR=0\nBUILD=8127\nPATCH=18\nPATCH=19\n",
            "MAJOR=158\nMINOR=0\nBUILD=8127\nPATCH=+18\n",
        ] {
            assert!(release.check_source_version(source).is_err(), "{source}");
        }
    }

    #[test]
    fn refuses_missing_wrong_channel_or_oversized_upstream_evidence() {
        for value in [
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::json!([{
                "channel": "Beta", "platform": "Mac", "version": "158.0.8127.18",
                "hashes": { "chromium": "a".repeat(40) }
            }]),
            serde_json::json!([{
                "channel": "Stable", "platform": "Windows", "version": "158.0.8127.18",
                "hashes": { "chromium": "a".repeat(40) }
            }]),
            serde_json::json!([{
                "channel": "Stable", "platform": "Mac", "version": "158.0.8127",
                "hashes": { "chromium": "a".repeat(40) }
            }]),
            serde_json::json!([{
                "channel": "Stable", "platform": "Mac", "version": "158.0.8127.18",
                "hashes": { "chromium": "a".repeat(39) }
            }]),
        ] {
            assert!(StableRelease::from_metadata(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        let mut bytes = metadata();
        bytes.resize(MAX_METADATA_BYTES as usize, b' ');
        StableRelease::from_metadata(&bytes).unwrap();
        bytes.push(b' ');
        assert!(StableRelease::from_metadata(&bytes).is_err());
    }
}
