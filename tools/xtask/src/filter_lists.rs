//! The pinned ad and tracker lists that are compiled into the browser.

use anyhow::{Context, Result, ensure};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use stainless_release::{is_hex, sha256_reader};
use std::fs;
use std::path::Path;
use std::time::Duration;

const DIRECTORY: &str = "chromium/filter-lists";
const REPOSITORY: &str = "easylist/easylist";
/// The branch of the upstream repository with the finished lists.
const BRANCH: &str = "gh-pages";
/// A list with fewer lines is truncated or something else.
const MIN_LINES: usize = 10_000;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    schema_version: u32,
    /// The newest version date of the lists. Also identifies the compiled rules.
    version: String,
    revision: String,
    license: String,
    lists: Vec<List>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct List {
    name: String,
    file: String,
    sha256: String,
}

impl Manifest {
    /// Reads the manifest and checks the lists against it.
    pub(super) fn load(root: &Path) -> Result<Self> {
        let directory = root.join(DIRECTORY);
        let path = directory.join("manifest.json");
        let manifest: Self = serde_json::from_slice(
            &fs::read(&path).with_context(|| format!("Cannot read {}", path.display()))?,
        )
        .with_context(|| format!("Invalid {}", path.display()))?;
        ensure!(
            manifest.schema_version == 1
                && is_hex(&manifest.revision, 40)
                && !manifest.lists.is_empty(),
            "Invalid {}",
            path.display()
        );
        let mut newest = String::new();
        for list in &manifest.lists {
            let text = fs::read_to_string(directory.join(&list.file))
                .with_context(|| format!("Cannot read the {} list", list.name))?;
            ensure!(
                sha256_reader(text.as_bytes())? == list.sha256,
                "The {} list does not match its SHA-256 in {}",
                list.name,
                path.display()
            );
            newest = newest.max(version(&text, &list.name)?);
        }
        ensure!(
            newest == manifest.version,
            "{} says version {}, but the lists are version {newest}",
            path.display(),
            manifest.version
        );
        Ok(manifest)
    }

    pub(super) fn gn_args(&self, root: &Path) -> Result<String> {
        let directory = root.join(DIRECTORY);
        let directory = directory
            .to_str()
            .filter(|path| !path.contains(['"', '$', '\\', ',']))
            .context("The checkout path has characters that GN arguments cannot hold")?;
        Ok(format!(
            "stainless_filter_lists_dir = \"{directory}\"\nstainless_filter_lists_version = \"{}\"\n",
            self.version
        ))
    }

    /// What the build manifest and the SBOMs record about the lists.
    pub(super) fn provenance(&self) -> serde_json::Value {
        self.lists
            .iter()
            .map(|list| {
                serde_json::json!({
                    "name": list.name,
                    "version": self.version,
                    "url": url(&self.revision, &list.file),
                    "sha256": list.sha256,
                    "license": self.license,
                })
            })
            .collect()
    }
}

fn url(revision: &str, file: &str) -> String {
    format!("https://raw.githubusercontent.com/{REPOSITORY}/{revision}/{file}")
}

/// Checks that `text` is the complete list called `name` and returns its version.
fn version(text: &str, name: &str) -> Result<String> {
    let header = |field: &str| {
        text.lines()
            .take(20)
            .find_map(|line| line.strip_prefix(&format!("! {field}: ")))
    };
    ensure!(
        text.starts_with("[Adblock Plus ") && header("Title") == Some(name),
        "This is not the {name} list"
    );
    ensure!(
        text.lines().count() >= MIN_LINES && text.ends_with('\n'),
        "The {name} list is incomplete"
    );
    header("Version")
        .filter(|version| version.len() == 12 && version.bytes().all(|byte| byte.is_ascii_digit()))
        .map(str::to_owned)
        .with_context(|| format!("The {name} list has no valid version"))
}

/// Replaces the pinned lists with the newest upstream ones.
pub(super) fn update(root: &Path) -> Result<()> {
    let mut manifest = Manifest::load(root)?;
    let client = Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(60))
        .user_agent("stainless-xtask")
        .build()?;
    let get = |url: &str| -> Result<String> {
        client
            .get(url)
            .send()
            .and_then(|response| response.error_for_status())
            .and_then(|response| response.text())
            .with_context(|| format!("Cannot download {url}"))
    };
    let head: serde_json::Value = serde_json::from_str(&get(&format!(
        "https://api.github.com/repos/{REPOSITORY}/commits/{BRANCH}"
    ))?)?;
    let revision = head["sha"]
        .as_str()
        .filter(|sha| is_hex(sha, 40))
        .context("GitHub returned no revision for the lists")?;
    let mut newest = String::new();
    let mut texts = Vec::new();
    for list in &mut manifest.lists {
        let text = get(&url(revision, &list.file))?;
        newest = newest.max(version(&text, &list.name)?);
        list.sha256 = sha256_reader(text.as_bytes())?;
        texts.push(text);
    }
    ensure!(
        newest >= manifest.version,
        "The upstream lists ({newest}) are older than the pinned ones ({})",
        manifest.version
    );
    manifest.version = newest;
    manifest.revision = revision.to_owned();
    // Everything was downloaded and checked, so a failure above changes no file.
    let directory = root.join(DIRECTORY);
    for (list, text) in manifest.lists.iter().zip(&texts) {
        fs::write(directory.join(&list.file), text)?;
    }
    fs::write(
        directory.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)? + "\n",
    )?;
    Manifest::load(root)?;
    println!("Pinned filter lists: version {}", manifest.version);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(name: &str, version: &str, lines: usize) -> String {
        format!("[Adblock Plus 2.0]\n! Version: {version}\n! Title: {name}\n")
            + &"||ads.example^\n".repeat(lines)
    }

    fn fixture(text: &str, manifest_version: &str) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join(DIRECTORY);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("sample.txt"), text).unwrap();
        let manifest = Manifest {
            schema_version: 1,
            version: manifest_version.into(),
            revision: "a".repeat(40),
            license: "CC-BY-SA-3.0".into(),
            lists: vec![List {
                name: "Sample".into(),
                file: "sample.txt".into(),
                sha256: sha256_reader(text.as_bytes()).unwrap(),
            }],
        };
        fs::write(
            directory.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        root
    }

    #[test]
    fn the_checked_in_lists_match_their_manifest() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let manifest = Manifest::load(&root).unwrap();
        let names: Vec<_> = manifest.lists.iter().map(|list| &*list.name).collect();
        // The build file and the license name these two.
        assert_eq!(names, ["EasyList", "EasyPrivacy"]);
        assert!(root.join(DIRECTORY).join("LICENSE.txt").is_file());
    }

    #[test]
    fn a_changed_list_or_version_is_refused() {
        let good = list("Sample", "202601020304", MIN_LINES);
        let root = fixture(&good, "202601020304");
        assert!(Manifest::load(root.path()).is_ok());
        fs::write(
            root.path().join(DIRECTORY).join("sample.txt"),
            good.clone() + "@@*\n",
        )
        .unwrap();
        let error = Manifest::load(root.path()).unwrap_err().to_string();
        assert!(error.contains("does not match its SHA-256"), "{error}");
        assert!(Manifest::load(fixture(&good, "202601020305").path()).is_err());
    }

    #[test]
    fn incomplete_and_foreign_lists_are_refused() {
        let good = list("Sample", "202601020304", MIN_LINES);
        assert_eq!(version(&good, "Sample").unwrap(), "202601020304");
        for (bad, name) in [
            (good.clone(), "Other"),
            (good.trim_end().to_owned(), "Sample"),
            (list("Sample", "202601020304", 5), "Sample"),
            (list("Sample", "soon", MIN_LINES), "Sample"),
            ("<html>".to_owned() + &good, "Sample"),
        ] {
            assert!(version(&bad, name).is_err());
        }
    }

    #[test]
    fn gn_arguments_refuse_paths_that_need_quoting() {
        let text = list("Sample", "202601020304", MIN_LINES);
        let manifest = Manifest::load(fixture(&text, "202601020304").path()).unwrap();
        assert_eq!(
            manifest.gn_args(Path::new("/src")).unwrap(),
            "stainless_filter_lists_dir = \"/src/chromium/filter-lists\"\nstainless_filter_lists_version = \"202601020304\"\n"
        );
        assert!(manifest.gn_args(Path::new("/a\"b")).is_err());
        assert!(manifest.gn_args(Path::new("/a,b")).is_err());
    }
}
