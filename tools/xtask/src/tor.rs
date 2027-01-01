//! The Tor Project's program for the app, from the archive that `components/tor/bundle.json` pins.
//! It is a separate program under the GPL, so a release has its license and sources.
//! docs/tor-design.md has the steps for a new version.

use crate::{Workspace, output, run};
use anyhow::{Context, Result, ensure};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use stainless_release::{is_hex, sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const PIN: &str = "components/tor/bundle.json";
const FOLDER: &str = "Contents/Helpers/Tor";
const NOTICES: &str = "TOR-NOTICES.txt";
/// Their names in the app, and where they are in the archive.
const PROGRAMS: [(&str, &str); 3] = [
    ("libevent-2.1.7.dylib", "tor/libevent-2.1.7.dylib"),
    ("lyrebird", "tor/pluggable_transports/lyrebird"),
    ("tor", "tor/tor"),
];
/// The bridges that the Tor Project gives to everyone.
const BRIDGES: &str = "tor/pluggable_transports/pt_config.json";
/// Nothing but programs can be in the folder for them, or the app cannot be signed.
const APP_BRIDGES: &str = "Contents/Resources/tor-bridges.json";
const GPL: &str = "components/tor/licenses/gpl-3.0.txt";
const MAX_ARCHIVE: u64 = 256 * 1024 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bundle {
    /// The one of Tor Browser.
    version: String,
    url: String,
    sha256: String,
    /// Hides what Tor sends. All of its licenses are permissive, so a release has no source of it.
    transport: Transport,
    /// Of everything else in the programs.
    sources: Vec<Source>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Transport {
    name: String,
    version: String,
    license: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    name: String,
    version: String,
    license: String,
    url: String,
    sha256: String,
}

impl Bundle {
    pub(super) fn load(root: &Path) -> Result<Self> {
        let bundle: Self = serde_json::from_slice(&fs::read(root.join(PIN))?)
            .with_context(|| format!("{PIN} is not valid"))?;
        let file = format!("/tor-expert-bundle-macos-aarch64-{}.tar.gz", bundle.version);
        ensure!(
            bundle
                .url
                .strip_prefix("https://archive.torproject.org/")
                .is_some_and(|path| path.ends_with(&file)),
            "{PIN} does not name a bundle of the Tor Project"
        );
        for source in &bundle.sources {
            ensure!(
                source.url.starts_with("https://")
                    && source.url.ends_with(&format!("/{}", source.file())),
                "{PIN} names another source than {} {}",
                source.name,
                source.version
            );
        }
        bundle.source("tor")?;
        Ok(bundle)
    }

    fn source(&self, name: &str) -> Result<&Source> {
        self.sources
            .iter()
            .find(|source| source.name == name)
            .with_context(|| format!("{PIN} has no source of {name}"))
    }

    fn notice(&self) -> String {
        let mut text = String::from(
            "Stainless contains the program tor of the Tor Project, with OpenSSL and libevent in it.\n\
             It is a separate program under the GNU General Public License, version 3.\n\
             Stainless is not made or endorsed by the Tor Project.\n\n\
             The sources are next to this version of Stainless on its release page:\n",
        );
        for source in &self.sources {
            text += &format!("  {} (from {})\n", source.file(), source.url);
        }
        text + &format!(
            "\nFor bridges, it also contains the program {} {} of the Tor Project ({}).\n\
             The Tor Project builds both with https://gitlab.torproject.org/tpo/applications/tor-browser-build\n\
             (version {}).\n\n",
            self.transport.name, self.transport.version, self.transport.license, self.version
        )
    }
}

impl Source {
    fn file(&self) -> String {
        format!("{}-{}.tar.gz", self.name, self.version)
    }
}

/// Downloads an archive once for all checkouts.
fn fetch(cache: &Path, url: &str, sha: &str) -> Result<PathBuf> {
    ensure!(is_hex(sha, 64), "{PIN} has an invalid SHA-256 for {url}");
    let folder = cache.join("tor");
    let path = folder.join(format!("{sha}.tar.gz"));
    if !path.exists() {
        fs::create_dir_all(&folder)?;
        eprintln!("Downloading {url}");
        let response = Client::builder()
            .https_only(true)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(600))
            .build()?
            .get(url)
            .send()?
            .error_for_status()?;
        let mut file = tempfile::NamedTempFile::new_in(&folder)?;
        std::io::copy(&mut response.take(MAX_ARCHIVE), &mut file)?;
        file.flush()?;
        ensure!(sha256(file.path())? == sha, "{url} is not the pinned file");
        file.persist(&path)?;
    }
    // Also what was there before.
    ensure!(
        sha256(&path)? == sha,
        "{} changed after its download",
        path.display()
    );
    Ok(path)
}

/// Puts Tor, its bridges and its licenses into the app. The map of countries and the other program for
/// bridges stay out until something uses them.
pub(super) fn stage(workspace: &Workspace, app: &Path) -> Result<()> {
    let bundle = Bundle::load(&workspace.root)?;
    let archive = fetch(&workspace.cache, &bundle.url, &bundle.sha256)?;
    let folder = app.join(FOLDER);
    let licenses = unpack(&archive, &folder, &app.join(APP_BRIDGES))?;
    let gpl = fs::read_to_string(workspace.root.join(GPL))?;
    fs::write(
        app.join("Contents/Resources").join(NOTICES),
        format!(
            "{}{licenses}===== GNU General Public License =====\n\n{gpl}",
            bundle.notice()
        ),
    )?;
    // The signatures in the archive are not valid, and macOS runs no program without one.
    for (name, _) in PROGRAMS {
        run(Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--timestamp=none"])
            .arg(folder.join(name)))?;
    }
    let transport = &bundle.transport;
    let version = output(Command::new(folder.join(&transport.name)).arg("--version"))?;
    ensure!(
        version.trim() == format!("{} {}", transport.name, transport.version),
        "{PIN} names another version of {} than the program: {version}",
        transport.name
    );
    let version = output(Command::new(folder.join("tor")).arg("--version"))?;
    for (name, before, after) in [
        ("tor", "Tor version ", " ("),
        ("libevent", "Libevent ", ","),
        ("openssl", "OpenSSL ", ","),
    ] {
        let pinned = &bundle.source(name)?.version;
        ensure!(
            version.contains(&format!("{before}{pinned}{after}")),
            "{PIN} names another version of {name} than the program: {version}"
        );
    }
    Ok(())
}

/// The GPL asks for them with each release.
pub(super) fn add_sources(workspace: &Workspace, release: &Path) -> Result<()> {
    for source in &Bundle::load(&workspace.root)?.sources {
        fs::copy(
            fetch(&workspace.cache, &source.url, &source.sha256)?,
            release.join(source.file()),
        )?;
    }
    Ok(())
}

/// Returns the licenses.
fn unpack(archive: &Path, folder: &Path, bridges: &Path) -> Result<String> {
    let work = tempfile::tempdir()?;
    let names = ["tor", "openssl", "libevent", "lyrebird"];
    run(Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(work.path())
        .args(PROGRAMS.map(|(_, path)| path))
        .arg(BRIDGES)
        .args(names.map(|name| format!("docs/{name}.txt"))))?;
    let mut licenses = String::new();
    for name in names {
        let license = fs::read_to_string(work.path().join(format!("docs/{name}.txt")))?;
        ensure!(!license.trim().is_empty(), "The license of {name} is empty");
        licenses += &format!("===== {name} =====\n\n{license}\n");
    }
    fs::create_dir_all(folder)?;
    for (name, path) in PROGRAMS {
        fs::copy(work.path().join(path), folder.join(name))?;
    }
    fs::copy(work.path().join(BRIDGES), bridges)?;
    Ok(licenses)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn takes_only_pinned_archives() {
        let folder = tempfile::tempdir().unwrap();
        let load = |from: &str, to: &str| {
            let pin = fs::read_to_string(root().join(PIN)).unwrap();
            assert!(pin.contains(from), "{from}");
            fs::create_dir_all(folder.path().join("components/tor")).unwrap();
            fs::write(folder.path().join(PIN), pin.replace(from, to)).unwrap();
            Bundle::load(folder.path())
        };
        assert!(load("macos", "macos").is_ok());
        for (from, to) in [
            ("macos-aarch64", "macos-x86_64"),
            (
                "https://archive.torproject.org/",
                "https://archive.example/",
            ),
            ("https://github.com", "http://github.com"),
            ("\"version\": \"3.5.10\"", "\"version\": \"3.5.9\""),
            ("\"name\": \"tor\"", "\"name\": \"other\""),
        ] {
            assert!(load(from, to).is_err(), "{to}");
        }

        // What is there already is checked again.
        let cache = folder.path().join("tor");
        fs::create_dir(&cache).unwrap();
        let file = cache.join("synthetic");
        fs::write(&file, "synthetic").unwrap();
        let sha = sha256(&file).unwrap();
        let named = cache.join(format!("{sha}.tar.gz"));
        fs::rename(&file, &named).unwrap();
        assert_eq!(fetch(folder.path(), "unused", &sha).unwrap(), named);
        fs::write(&named, "changed").unwrap();
        assert!(fetch(folder.path(), "unused", &sha).is_err());
        assert!(fetch(folder.path(), "unused", "../escape").is_err());
    }

    #[test]
    fn unpacks_only_what_the_app_needs() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        for file in [
            "tor/tor",
            "tor/libevent-2.1.7.dylib",
            "tor/pluggable_transports/lyrebird",
            "tor/pluggable_transports/other",
            BRIDGES,
            "data/geoip",
            "docs/tor.txt",
            "docs/openssl.txt",
            "docs/libevent.txt",
            "docs/lyrebird.txt",
        ] {
            let path = source.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, format!("synthetic {file}")).unwrap();
        }
        let archive = root.path().join("archive.tar.gz");
        let pack = || {
            run(Command::new("/usr/bin/tar")
                .arg("-czf")
                .arg(&archive)
                .arg("-C")
                .arg(&source)
                .args(["tor", "docs", "data"]))
            .unwrap();
        };
        pack();
        let folder = root.path().join("app/Tor");
        let bridges = root.path().join("bridges.json");
        let licenses = unpack(&archive, &folder, &bridges).unwrap();
        assert_eq!(
            fs::read_to_string(&bridges).unwrap(),
            format!("synthetic {BRIDGES}")
        );
        for name in ["tor", "openssl", "libevent", "lyrebird"] {
            assert!(licenses.contains(&format!("synthetic docs/{name}.txt")));
        }
        let mut names: Vec<_> = fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, PROGRAMS.map(|(name, _)| name));

        fs::write(source.join("docs/openssl.txt"), "").unwrap();
        pack();
        assert!(unpack(&archive, &folder, &bridges).is_err());
    }

    /// Downloads the pinned archives into the build cache.
    #[test]
    #[ignore = "needs the archives of the Tor Project"]
    fn the_pinned_program_runs() {
        let workspace = Workspace::load().unwrap();
        let app = tempfile::tempdir().unwrap();
        fs::create_dir_all(app.path().join("Contents/Resources")).unwrap();
        stage(&workspace, app.path()).unwrap();
        crate::package::verify_dependencies(&workspace, app.path()).unwrap();
        crate::package::sign_inside_out(app.path()).unwrap();
        let sources = tempfile::tempdir().unwrap();
        add_sources(&workspace, sources.path()).unwrap();
        assert_eq!(fs::read_dir(sources.path()).unwrap().count(), 3);
    }

    #[test]
    fn the_notice_names_the_license_and_all_sources() {
        let bundle = Bundle::load(&root()).unwrap();
        let notice = bundle.notice();
        assert!(notice.contains("General Public License, version 3"));
        assert!(notice.contains(&bundle.transport.name));
        for source in &bundle.sources {
            assert!(notice.contains(&source.file()) && notice.contains(&source.url));
        }
        let gpl = fs::read_to_string(root().join(GPL)).unwrap();
        assert!(gpl.contains("Version 3, 29 June 2007"));
    }
}
