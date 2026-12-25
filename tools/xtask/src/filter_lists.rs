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
/// The same for a regional list. They are much shorter.
const MIN_REGIONAL_LINES: usize = 500;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    schema_version: u32,
    /// The newest version date of the lists. Also identifies the compiled rules.
    version: String,
    revision: String,
    license: String,
    lists: Vec<List>,
    /// Lists for the sites of one language. The user turns them on.
    regional: Vec<RegionalList>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct List {
    name: String,
    file: String,
    sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RegionalList {
    name: String,
    /// `<ISO 639 language of the sites>.txt`
    file: String,
    sha256: String,
    repository: String,
    branch: String,
    /// The list in the repository, or a directory with the parts of the list.
    path: String,
    revision: String,
    /// When `revision` was committed. Not every list has a version of its own.
    version: String,
}

impl RegionalList {
    fn check(&self, text: &str) -> Result<()> {
        ensure!(
            text.lines().count() >= MIN_REGIONAL_LINES && text.ends_with('\n'),
            "The {} list is incomplete",
            self.name
        );
        ensure!(
            self.path.ends_with('/') || header(text, "Title") == Some(&self.name),
            "This is not the {} list",
            self.name
        );
        Ok(())
    }

    fn url(&self) -> String {
        format!(
            "https://github.com/{}/tree/{}/{}",
            self.repository, self.revision, self.path
        )
    }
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
            manifest.schema_version == 2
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
        for list in &manifest.regional {
            let text = fs::read_to_string(directory.join(&list.file))
                .with_context(|| format!("Cannot read the {} list", list.name))?;
            ensure!(
                is_hex(&list.revision, 40) && is_version(&list.version),
                "Invalid {} list in {}",
                list.name,
                path.display()
            );
            ensure!(
                sha256_reader(text.as_bytes())? == list.sha256,
                "The {} list does not match its SHA-256 in {}",
                list.name,
                path.display()
            );
            list.check(&text)?;
        }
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
            .chain(self.regional.iter().map(|list| {
                serde_json::json!({
                    "name": list.name,
                    "version": list.version,
                    "url": list.url(),
                    "sha256": list.sha256,
                    "license": self.license,
                })
            }))
            .collect()
    }
}

fn url(revision: &str, file: &str) -> String {
    format!("https://raw.githubusercontent.com/{REPOSITORY}/{revision}/{file}")
}

/// The value of a field in the comments at the top of a list.
fn header<'a>(text: &'a str, field: &str) -> Option<&'a str> {
    let prefix = format!("! {field}: ");
    text.lines()
        .take(20)
        .find_map(|line| line.strip_prefix(&prefix))
}

fn is_version(version: &str) -> bool {
    version.len() == 12 && version.bytes().all(|byte| byte.is_ascii_digit())
}

/// Checks that `text` is the complete list called `name` and returns its version.
fn version(text: &str, name: &str) -> Result<String> {
    ensure!(
        text.starts_with("[Adblock Plus ") && header(text, "Title") == Some(name),
        "This is not the {name} list"
    );
    ensure!(
        text.lines().count() >= MIN_LINES && text.ends_with('\n'),
        "The {name} list is incomplete"
    );
    header(text, "Version")
        .filter(|version| is_version(version))
        .map(str::to_owned)
        .with_context(|| format!("The {name} list has no valid version"))
}

/// The newest revision of a branch and the time of its commit, as `YYYYMMDDHHMM`.
fn head(
    get: &impl Fn(&str) -> Result<String>,
    repository: &str,
    branch: &str,
) -> Result<(String, String)> {
    let head: serde_json::Value = serde_json::from_str(&get(&format!(
        "https://api.github.com/repos/{repository}/commits/{branch}"
    ))?)?;
    let revision = head["sha"]
        .as_str()
        .filter(|sha| is_hex(sha, 40))
        .with_context(|| format!("GitHub returned no revision for {repository}"))?;
    let version: String = head["commit"]["committer"]["date"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_digit)
        .take(12)
        .collect();
    ensure!(
        is_version(&version),
        "GitHub returned no commit time for {repository}"
    );
    Ok((revision.to_owned(), version))
}

/// Downloads a regional list, and joins its parts in the order of their names.
fn regional_text(get: &impl Fn(&str) -> Result<String>, list: &RegionalList) -> Result<String> {
    let raw = |path: &str| {
        get(&format!(
            "https://raw.githubusercontent.com/{}/{}/{path}",
            list.repository, list.revision
        ))
    };
    let Some(directory) = list.path.strip_suffix('/') else {
        return raw(&list.path);
    };
    let entries: Vec<serde_json::Value> = serde_json::from_str(&get(&format!(
        "https://api.github.com/repos/{}/contents/{directory}?ref={}",
        list.repository, list.revision
    ))?)?;
    let mut paths: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .filter(|path| path.ends_with(".txt"))
        .collect();
    paths.sort_unstable();
    let mut text = String::new();
    for path in paths {
        text += &format!("! *** {path} ***\n{}", raw(path)?);
        if !text.ends_with('\n') {
            text.push('\n');
        }
    }
    Ok(text)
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
    let (revision, _) = head(&get, REPOSITORY, BRANCH)?;
    let mut newest = String::new();
    let mut texts = Vec::new();
    for list in &mut manifest.lists {
        let text = get(&url(&revision, &list.file))?;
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
    manifest.revision = revision;
    for list in &mut manifest.regional {
        let (revision, version) = head(&get, &list.repository, &list.branch)?;
        ensure!(
            version >= list.version,
            "The upstream {} list ({version}) is older than the pinned one ({})",
            list.name,
            list.version
        );
        list.revision = revision;
        list.version = version;
        let text = regional_text(&get, list)?;
        list.check(&text)?;
        list.sha256 = sha256_reader(text.as_bytes())?;
        texts.push(text);
    }
    // Everything was downloaded and checked, so a failure above changes no file.
    let directory = root.join(DIRECTORY);
    let files = manifest.lists.iter().map(|list| &list.file);
    let files = files.chain(manifest.regional.iter().map(|list| &list.file));
    for (file, text) in files.zip(&texts) {
        fs::write(directory.join(file), text)?;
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
            schema_version: 2,
            version: manifest_version.into(),
            revision: "a".repeat(40),
            license: "CC-BY-SA-3.0".into(),
            lists: vec![List {
                name: "Sample".into(),
                file: "sample.txt".into(),
                sha256: sha256_reader(text.as_bytes()).unwrap(),
            }],
            regional: vec![],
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
        let regional: Vec<_> = manifest.regional.iter().map(|list| &*list.file).collect();
        assert_eq!(regional, ["ar.txt", "de.txt", "fr.txt", "it.txt", "zh.txt"]);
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

    fn regional(path: &str) -> RegionalList {
        RegionalList {
            name: "Sample".into(),
            file: "xx.txt".into(),
            sha256: String::new(),
            repository: "example/lists".into(),
            branch: "main".into(),
            path: path.into(),
            revision: "a".repeat(40),
            version: "202601020304".into(),
        }
    }

    #[test]
    fn incomplete_and_foreign_regional_lists_are_refused() {
        let good = list("Sample", "202601020304", MIN_REGIONAL_LINES);
        let file = regional("list.txt");
        assert!(file.check(&good).is_ok());
        assert!(file.check(good.trim_end()).is_err());
        assert!(file.check(&list("Sample", "202601020304", 5)).is_err());
        assert!(
            file.check(&list("Other", "202601020304", MIN_REGIONAL_LINES))
                .is_err()
        );
        // The parts of a list have no title.
        let parts = "||ads.example^\n".repeat(MIN_REGIONAL_LINES);
        assert!(file.check(&parts).is_err());
        assert!(regional("parts/").check(&parts).is_ok());
    }

    #[test]
    fn a_list_in_parts_is_joined_in_the_order_of_their_names() {
        let get = |url: &str| -> Result<String> {
            Ok(if url.contains("/contents/parts?ref=") {
                r#"[{"path":"parts/b.txt"},{"path":"parts/a.txt"},{"path":"parts/tool.py"}]"#.into()
            } else if url.ends_with("/parts/a.txt") {
                "||a.example^".into()
            } else {
                assert!(url.ends_with("/parts/b.txt"), "{url}");
                "||b.example^\n".into()
            })
        };
        assert_eq!(
            regional_text(&get, &regional("parts/")).unwrap(),
            "! *** parts/a.txt ***\n||a.example^\n! *** parts/b.txt ***\n||b.example^\n"
        );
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
