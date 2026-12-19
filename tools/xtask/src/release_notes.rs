//! The release notes that the browser shows on its What's New page.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use stainless_release::{Product, Version};
use std::fs;
use std::path::Path;

pub(super) const PATH: &str = "chromium/release-notes.json";
const MAX_RELEASES: usize = 10;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleaseNotes {
    schema_version: u32,
    releases: Vec<Release>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Release {
    version: Version,
    changes: Vec<String>,
}

/// Base64 of the notes up to `product`'s version, for the `stainless_release_notes` GN
/// argument. Base64 needs no quoting in GN, the build flag header or C++.
pub(super) fn encoded(root: &Path, product: &Product) -> Result<String> {
    let json =
        fs::read_to_string(root.join(PATH)).with_context(|| format!("Cannot read {PATH}"))?;
    let notes = select(&json, &product.version).with_context(|| format!("Invalid {PATH}"))?;
    Ok(STANDARD.encode(serde_json::to_vec(&notes)?))
}

fn select(json: &str, current: &Version) -> Result<ReleaseNotes> {
    let mut notes: ReleaseNotes = serde_json::from_str(json)?;
    ensure!(
        notes.schema_version == 1,
        "Unsupported release notes schema"
    );
    ensure!(
        notes
            .releases
            .windows(2)
            .all(|pair| pair[0].version > pair[1].version),
        "List each release once, newest first"
    );
    for release in &notes.releases {
        ensure!(
            !release.changes.is_empty()
                && release
                    .changes
                    .iter()
                    .all(|change| !change.trim().is_empty()),
            "{} has an empty list of changes or an empty change",
            release.version
        );
    }
    // Notes for the next release are written before its version bump.
    notes.releases.retain(|release| release.version <= *current);
    ensure!(
        notes
            .releases
            .first()
            .is_some_and(|release| release.version == *current),
        "Add release notes for {current}"
    );
    notes.releases.truncate(MAX_RELEASES);
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notes(versions: &[&str]) -> String {
        let releases: Vec<_> = versions
            .iter()
            .map(|version| serde_json::json!({"version": version, "changes": ["Synthetic"]}))
            .collect();
        serde_json::json!({"schema_version": 1, "releases": releases}).to_string()
    }

    fn selected(json: &str, current: &str) -> Result<Vec<String>> {
        Ok(select(json, &current.parse()?)?
            .releases
            .iter()
            .map(|release| release.version.to_string())
            .collect())
    }

    #[test]
    fn leaves_out_releases_newer_than_the_product() {
        let json = notes(&["0.1.0-preview.11", "0.1.0-preview.10", "0.1.0-preview.9"]);
        assert_eq!(
            selected(&json, "0.1.0-preview.10").unwrap(),
            ["0.1.0-preview.10", "0.1.0-preview.9"]
        );
    }

    #[test]
    fn requires_notes_for_the_product_version() {
        let error = selected(&notes(&["0.1.0-preview.9"]), "0.1.0-preview.10").unwrap_err();
        assert!(error.to_string().contains("0.1.0-preview.10"), "{error}");
    }

    #[test]
    fn rejects_unordered_repeated_and_empty_notes() {
        for json in [
            notes(&["0.1.0-preview.9", "0.1.0-preview.10"]),
            notes(&["0.1.0-preview.10", "0.1.0-preview.10"]),
            notes(&["0.1.0-preview.10"]).replace("Synthetic", " "),
            notes(&["0.1.0-preview.10"]).replace("\"Synthetic\"", ""),
            notes(&["0.1.0-preview.10"]).replace(":1", ":2"),
        ] {
            assert!(selected(&json, "0.1.0-preview.10").is_err(), "{json}");
        }
    }
}
