//! Turns the installed app into the newest one from a small signed download. See
//! docs/update-signing.md.
//!
//! A patch is a ZIP with `patch.json`, which describes the whole new app, and the data that
//! the installed app lacks. Every file is checked against its hash, however it was made.

use crate::bundle;
use anyhow::{Context, Result, bail, ensure};
use qbsdiff::Bspatch;
use serde::{Deserialize, Serialize};
use stainless_release::{Product, is_hex, sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub const MANIFEST_NAME: &str = "patch.json";
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
type Archive = zip::ZipArchive<File>;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub from: Product,
    pub to: Product,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Starts with `Stainless.app`, as in the full package.
    pub path: String,
    pub content: Content,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Content {
    Folder,
    Link {
        target: String,
    },
    File {
        size: u64,
        sha256: String,
        mode: u32,
        source: Source,
    },
}

/// `old` names a file of the installed app, `data` an entry of the patch.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    Unchanged { old: String },
    Difference { old: String, data: String },
    Whole { data: String },
}

/// Opens a patch and reads its manifest.
pub fn open(path: &Path) -> Result<(Archive, Manifest)> {
    let mut archive = zip::ZipArchive::new(File::open(path)?).context("Invalid update patch")?;
    let mut bytes = Vec::new();
    archive
        .by_name(MANIFEST_NAME)
        .context("The update patch has no manifest")?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_MANIFEST_BYTES,
        "The update patch manifest is too large"
    );
    let manifest: Manifest =
        serde_json::from_slice(&bytes).context("Malformed update patch manifest")?;
    ensure!(manifest.schema_version == 1, "Unsupported update patch");
    Ok((archive, manifest))
}

/// Builds the new app in the empty folder `destination`. The installed app is only read.
pub fn apply(installed: &Path, to: &Product, patch: &Path, destination: &Path) -> Result<()> {
    ensure!(
        fs::read_dir(destination)?.next().is_none(),
        "The folder for the patched app must be empty"
    );
    let (mut archive, manifest) = open(patch)?;
    ensure!(
        manifest.from == bundle::product(installed)? && manifest.to == *to,
        "The update patch is for other versions"
    );
    ensure!(
        manifest.entries.len() <= bundle::MAX_ENTRIES,
        "The update patch has too many entries"
    );
    let installed = installed.parent().context("Missing app folder")?;
    let mut links = Vec::new();
    let mut total = 0_u64;
    for Entry { path, content } in manifest.entries {
        validate_path(&path)?;
        let output = destination.join(&path);
        match content {
            Content::Folder => fs::create_dir_all(output)?,
            Content::Link { target } => {
                bundle::validate_link(&path, &target)?;
                links.push((output, target));
            }
            Content::File {
                size,
                sha256: expected,
                mode,
                source,
            } => {
                total = total.saturating_add(size);
                ensure!(
                    total <= bundle::MAX_EXPANDED_BYTES && is_hex(&expected, 64),
                    "Invalid file in the update patch"
                );
                fs::create_dir_all(output.parent().context("Missing parent folder")?)?;
                let file = File::options().write(true).create_new(true).open(&output)?;
                write(&source, installed, &mut archive, size, &file)
                    .with_context(|| format!("Cannot build {path}"))?;
                ensure!(
                    file.metadata()?.len() == size && sha256(&output)? == expected,
                    "{path} does not match the new version"
                );
                file.set_permissions(fs::Permissions::from_mode(mode & 0o755))?;
                file.sync_all()?;
            }
        }
    }
    bundle::create_links(links, destination)
}

fn write(
    source: &Source,
    installed: &Path,
    archive: &mut Archive,
    size: u64,
    mut output: &File,
) -> Result<()> {
    match source {
        Source::Unchanged { old } => {
            std::io::copy(&mut open_old(installed, old)?.take(size + 1), &mut output)?;
        }
        Source::Whole { data } => {
            std::io::copy(&mut archive.by_name(data)?.take(size + 1), &mut output)?;
        }
        Source::Difference { old, data } => {
            let mut before = Vec::new();
            open_old(installed, old)?.read_to_end(&mut before)?;
            let mut difference = Vec::new();
            archive.by_name(data)?.read_to_end(&mut difference)?;
            let patcher = Bspatch::new(&difference).context("Malformed difference")?;
            ensure!(patcher.hint_target_size() == size, "Unexpected size");
            let mut output = std::io::BufWriter::new(output);
            patcher.apply(&before, &mut output)?;
            output.flush()?;
        }
    }
    Ok(())
}

fn open_old(installed: &Path, path: &str) -> Result<File> {
    validate_path(path)?;
    let path = installed.join(path);
    if !path.symlink_metadata()?.is_file() {
        bail!("{} is not a file", path.display());
    }
    Ok(File::open(path)?)
}

fn validate_path(path: &str) -> Result<()> {
    bundle::validate_entry(path)?;
    ensure!(
        Path::new(path).starts_with("Stainless.app"),
        "Unexpected path in the update patch"
    );
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A synthetic installed app and a patch to its next version.
    pub(crate) struct Sample {
        pub from: Product,
        pub to: Product,
        pub installed: PathBuf,
        pub patch: PathBuf,
        folder: tempfile::TempDir,
    }

    fn product(build: u64) -> Product {
        Product {
            version: format!("0.1.0-preview.{build}").parse().unwrap(),
            build,
            channel: "preview".into(),
            profile_schema: 1,
        }
    }

    fn info(build: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        plist::to_writer_xml(
            &mut bytes,
            &serde_json::json!({
                "CFBundleIdentifier": "dev.stainless.browser",
                "CFBundleExecutable": "Stainless",
                "CFBundleShortVersionString": "156.0.8000.1",
                "CrProductDirName": "Stainless",
                "StainlessVersion": product(build).version.to_string(),
                "StainlessBuild": build,
                "StainlessChannel": "preview",
                "StainlessProfileSchema": 1,
            }),
        )
        .unwrap();
        bytes
    }

    fn file(bytes: &[u8], mode: u32, source: Source) -> Content {
        Content::File {
            size: bytes.len() as u64,
            sha256: stainless_release::sha256_reader(bytes).unwrap(),
            mode,
            source,
        }
    }

    fn entry(path: &str, content: Content) -> Entry {
        Entry {
            path: format!("Stainless.app/Contents/{path}"),
            content,
        }
    }

    impl Sample {
        fn write(&mut self, entries: Vec<Entry>, data: &[(&str, &[u8])]) -> Result<()> {
            let manifest = Manifest {
                schema_version: 1,
                from: self.from.clone(),
                to: self.to.clone(),
                entries,
            };
            let mut writer = zip::ZipWriter::new(File::create(&self.patch)?);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file(MANIFEST_NAME, options)?;
            serde_json::to_writer(&mut writer, &manifest)?;
            for (name, bytes) in data {
                writer.start_file(*name, options)?;
                writer.write_all(bytes)?;
            }
            writer.finish()?;
            Ok(())
        }

        fn apply(&self) -> Result<tempfile::TempDir> {
            let output = tempfile::tempdir_in(&self.folder)?;
            apply(&self.installed, &self.to, &self.patch, output.path())?;
            Ok(output)
        }
    }

    fn library(build: u64) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..50_000_u32).flat_map(u32::to_le_bytes).collect();
        bytes[1000] = build as u8;
        bytes
    }

    pub(crate) fn sample() -> Result<Sample> {
        let folder = tempfile::tempdir()?;
        let installed = folder.path().join("installed/Stainless.app");
        let contents = installed.join("Contents");
        fs::create_dir_all(contents.join("Versions/1"))?;
        fs::write(contents.join("Info.plist"), info(1))?;
        fs::write(contents.join("unchanged"), b"same in both")?;
        fs::write(contents.join("removed"), b"only in the old one")?;
        fs::write(contents.join("Versions/1/library"), library(1))?;
        let mut sample = Sample {
            from: product(1),
            to: product(2),
            installed,
            patch: folder.path().join("update.patch"),
            folder,
        };
        let old = |path: &str| format!("Stainless.app/Contents/{path}");
        let mut difference = Vec::new();
        qbsdiff::Bsdiff::new(&library(1), &library(2))
            .compare(std::io::Cursor::new(&mut difference))?;
        assert!(difference.len() < 1000);
        sample.write(
            vec![
                entry("empty", Content::Folder),
                entry(
                    "Info.plist",
                    file(&info(2), 0o644, Source::Whole { data: "0".into() }),
                ),
                entry(
                    "unchanged",
                    file(
                        b"same in both",
                        0o644,
                        Source::Unchanged {
                            old: old("unchanged"),
                        },
                    ),
                ),
                entry(
                    "Versions/2/library",
                    file(
                        &library(2),
                        0o755,
                        Source::Difference {
                            old: old("Versions/1/library"),
                            data: "1".into(),
                        },
                    ),
                ),
                entry("Versions/Current", Content::Link { target: "2".into() }),
            ],
            &[("0", &info(2)), ("1", &difference)],
        )?;
        Ok(sample)
    }

    #[test]
    fn builds_the_whole_new_app() -> Result<()> {
        let sample = sample()?;
        let output = sample.apply()?;
        let app = output.path().join("Stainless.app");
        let contents = app.join("Contents");
        assert_eq!(bundle::product(&app)?, sample.to);
        assert_eq!(fs::read(contents.join("unchanged"))?, b"same in both");
        assert_eq!(
            fs::read(contents.join("Versions/Current/library"))?,
            library(2)
        );
        let library = contents.join("Versions/2/library").metadata()?;
        assert_eq!(library.permissions().mode() & 0o777, 0o755);
        assert!(contents.join("empty").is_dir());
        assert!(!contents.join("removed").exists() && !contents.join("Versions/1").exists());
        assert_eq!(bundle::product(&sample.installed)?, sample.from);
        Ok(())
    }

    #[test]
    fn refuses_other_versions_and_unexpected_results() -> Result<()> {
        let mut sample = sample()?;
        fs::write(sample.installed.join("Contents/unchanged"), b"was changed!")?;
        let message = format!("{:#}", sample.apply().unwrap_err());
        assert!(
            message.contains("does not match the new version"),
            "{message}"
        );

        sample.to = product(3);
        assert!(sample.apply().is_err());
        Ok(())
    }

    #[test]
    fn never_reads_or_writes_outside_the_app() -> Result<()> {
        let mut sample = sample()?;
        let secret = sample.folder.path().join("secret");
        fs::write(&secret, b"private")?;
        std::os::unix::fs::symlink(&secret, sample.installed.join("Contents/link"))?;
        let unchanged = |old: &str| file(b"private", 0o644, Source::Unchanged { old: old.into() });
        for old in [
            "../secret",
            "Stainless.app/../../secret",
            "Stainless.app/Contents/link",
            "Other.app/secret",
        ] {
            sample.write(vec![entry("copy", unchanged(old))], &[])?;
            assert!(sample.apply().is_err(), "{old}");
        }
        let whole = || file(b"x", 0o644, Source::Whole { data: "0".into() });
        for path in ["../../../escape", "/escape"] {
            let mut escape = entry(path, whole());
            escape.path = path.into();
            sample.write(vec![escape], &[("0", b"x")])?;
            assert!(sample.apply().is_err(), "{path}");
        }
        let target = "../../../outside".to_owned();
        sample.write(vec![entry("link", Content::Link { target })], &[])?;
        assert!(sample.apply().is_err());
        Ok(())
    }
}
