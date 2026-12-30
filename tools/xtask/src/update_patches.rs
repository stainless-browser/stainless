//! Creates the patches that let older versions download only what changed. See
//! docs/releasing.md.

use crate::update_keys::record_checksum;
use anyhow::{Context, Result, ensure};
use qbsdiff::{Bsdiff, ParallelScheme};
use stainless_release::signing::{Patch, patch_name};
use stainless_release::{
    Asset, FEED_NAME, Product, SIGNED_FEED_NAME, UpdateFeed, sha256, verify_asset,
};
use stainless_updater::bundle;
use stainless_updater::patch::{self, Content, Entry, MANIFEST_NAME, Manifest, Source};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

/// A patch that saves less than a fifth of the download is not worth its own file.
const WORTHWHILE_PERCENT: u64 = 80;

/// Returns the package's patches, sorted by the version that they update.
pub(super) fn find(directory: &Path, feed: &UpdateFeed) -> Result<Vec<Patch>> {
    let mut patches = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path
            .extension()
            .is_none_or(|extension| extension != "patch")
        {
            continue;
        }
        let (_, manifest) =
            patch::open(&path).with_context(|| format!("Cannot read {}", path.display()))?;
        let name = patch_name(&manifest.from, &feed.release);
        ensure!(
            manifest.to == feed.release && path.file_name().is_some_and(|file| *file == *name),
            "{} belongs to a different release",
            path.display()
        );
        patches.push(Patch {
            from: manifest.from,
            asset: Asset {
                size: path.metadata()?.len(),
                sha256: sha256(&path)?,
                name,
            },
        });
    }
    patches.sort_by_key(|patch| patch.from.build);
    Ok(patches)
}

/// Adds a patch from each older package to the new one. Existing patches are kept, so an
/// interrupted run can be repeated.
pub(super) fn create(package: &Path, previous: &[PathBuf]) -> Result<()> {
    create_with(package, previous, bundle::validate)
}

fn create_with(
    package: &Path,
    previous: &[PathBuf],
    validate: impl Fn(&Path, &Product) -> Result<()>,
) -> Result<()> {
    ensure!(
        !package.join(SIGNED_FEED_NAME).exists(),
        "The package is already signed; patches must be added before that"
    );
    let work = tempfile::tempdir()?;
    let feed = unpack(package, &work.path().join("new"))?;
    for (index, older) in previous.iter().enumerate() {
        let folder = work.path().join(format!("old-{index}"));
        let from = unpack(older, &folder)?;
        ensure!(
            from.release.build < feed.release.build && from.release.version < feed.release.version,
            "{} is not older than {}",
            from.release.version,
            feed.release.version
        );
        let name = patch_name(&from.release, &feed.release);
        let output = package.join(&name);
        if output.exists() {
            record_checksum(package, &name)?;
            println!("Kept {name}");
            continue;
        }
        let temporary = tempfile::NamedTempFile::new_in(work.path())?;
        write(
            &Tree::read(&folder)?,
            &Tree::read(&work.path().join("new"))?,
            &from,
            &feed,
            temporary.as_file(),
        )?;

        // Apply it as the updater does before anyone can download it.
        let patched = work.path().join(format!("patched-{index}"));
        fs::create_dir(&patched)?;
        patch::apply(
            &folder.join("Stainless.app"),
            &feed.release,
            temporary.path(),
            &patched,
        )
        .with_context(|| format!("{name} does not work"))?;
        ensure!(
            Tree::read(&patched)?.entries == Tree::read(&work.path().join("new"))?.entries,
            "{name} does not produce the new app"
        );
        validate(&patched.join("Stainless.app"), &feed.release)?;

        let size = temporary.as_file().metadata()?.len();
        if size * 100 > feed.asset.size * WORTHWHILE_PERCENT {
            println!("Skipped {name}: {size} bytes saves too little");
        } else {
            // The work folder can be on another volume, so copy and then rename.
            let mut copy = tempfile::NamedTempFile::new_in(package)?;
            std::io::copy(&mut File::open(temporary.path())?, &mut copy)?;
            copy.as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
            copy.as_file().sync_all()?;
            copy.persist(&output)?;
            record_checksum(package, &name)?;
            println!(
                "Created {name}: {size} bytes instead of {}",
                feed.asset.size
            );
        }
        fs::remove_dir_all(patched)?;
        fs::remove_dir_all(folder)?;
    }
    Ok(())
}

fn unpack(package: &Path, destination: &Path) -> Result<UpdateFeed> {
    let feed: UpdateFeed = serde_json::from_slice(
        &fs::read(package.join(FEED_NAME))
            .with_context(|| format!("{} is not a release package", package.display()))?,
    )?;
    feed.validate()?;
    let archive = package.join(&feed.asset.name);
    verify_asset(&archive, &feed.asset)?;
    fs::create_dir(destination)?;
    bundle::unpack(&archive, destination)?;
    Ok(feed)
}

#[derive(Debug, PartialEq, Eq)]
enum Item {
    Folder,
    Link(String),
    File {
        size: u64,
        sha256: String,
        mode: u32,
    },
}

/// What an unpacked app contains, by path.
struct Tree {
    root: PathBuf,
    entries: BTreeMap<String, Item>,
}

impl Tree {
    fn read(root: &Path) -> Result<Self> {
        let mut entries = BTreeMap::new();
        let mut folders = vec![root.join("Stainless.app")];
        while let Some(folder) = folders.pop() {
            entries.insert(relative(&folder, root)?, Item::Folder);
            for entry in fs::read_dir(&folder)? {
                let path = entry?.path();
                let metadata = path.symlink_metadata()?;
                let item = if metadata.is_dir() {
                    folders.push(path);
                    continue;
                } else if metadata.is_symlink() {
                    let target = fs::read_link(&path)?;
                    Item::Link(target.to_str().context("Link is not UTF-8")?.to_owned())
                } else {
                    ensure!(
                        metadata.is_file(),
                        "Unexpected file type: {}",
                        path.display()
                    );
                    Item::File {
                        size: metadata.len(),
                        sha256: sha256(&path)?,
                        mode: metadata.permissions().mode() & 0o777,
                    }
                };
                entries.insert(relative(&path, root)?, item);
            }
        }
        Ok(Self {
            root: root.to_owned(),
            entries,
        })
    }
}

fn relative(path: &Path, root: &Path) -> Result<String> {
    Ok(path
        .strip_prefix(root)?
        .to_str()
        .context("App path is not UTF-8")?
        .to_owned())
}

fn write(
    old: &Tree,
    new: &Tree,
    from: &UpdateFeed,
    to: &UpdateFeed,
    output: impl Write + std::io::Seek,
) -> Result<()> {
    let old_by_hash: HashMap<_, _> = old
        .entries
        .iter()
        .filter_map(|(path, item)| match item {
            Item::File { sha256, .. } => Some((sha256, path)),
            _ => None,
        })
        .collect();
    let mut archive = ZipWriter::new(output);
    let options = SimpleFileOptions::default().large_file(true);
    let mut entries = Vec::new();
    for (path, item) in &new.entries {
        let content = match item {
            Item::Folder => Content::Folder,
            Item::Link(target) => Content::Link {
                target: target.clone(),
            },
            Item::File { size, sha256, mode } => {
                let source = if let Some(old) = old_by_hash.get(sha256) {
                    Source::Unchanged {
                        old: (*old).clone(),
                    }
                } else {
                    let bytes = fs::read(new.root.join(path))?;
                    let data = format!("data/{}", entries.len());
                    // A Chromium update renames the framework's version folder.
                    let before = path.replace(&to.chromium_version, &from.chromium_version);
                    let difference = match old.entries.get(&before) {
                        Some(Item::File { .. }) => {
                            Some(difference(&fs::read(old.root.join(&before))?, &bytes)?)
                        }
                        _ => None,
                    };
                    match difference.filter(|difference| difference.len() < bytes.len()) {
                        Some(difference) => {
                            // It is already compressed.
                            archive.start_file(
                                &data,
                                options.compression_method(CompressionMethod::Stored),
                            )?;
                            archive.write_all(&difference)?;
                            Source::Difference { old: before, data }
                        }
                        None => {
                            archive.start_file(&data, options)?;
                            archive.write_all(&bytes)?;
                            Source::Whole { data }
                        }
                    }
                };
                Content::File {
                    size: *size,
                    sha256: sha256.clone(),
                    mode: *mode,
                    source,
                }
            }
        };
        entries.push(Entry {
            path: path.clone(),
            content,
        });
    }
    archive.start_file(MANIFEST_NAME, options)?;
    serde_json::to_writer(
        &mut archive,
        &Manifest {
            schema_version: 1,
            from: from.release.clone(),
            to: to.release.clone(),
            entries,
        },
    )?;
    archive.finish()?;
    Ok(())
}

fn difference(old: &[u8], new: &[u8]) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    Bsdiff::new(old, new)
        .compression_level(9)
        .parallel_scheme(ParallelScheme::Auto)
        .compare(std::io::Cursor::new(&mut output))?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes a package with a synthetic app of the given version.
    fn package(root: &Path, build: u64, chromium: &str) -> Result<PathBuf> {
        let version = format!("0.1.0-preview.{build}");
        let name = format!("Stainless-{version}-macos-arm64.zip");
        let folder = root.join(&version);
        fs::create_dir(&folder)?;
        let mut library: Vec<u8> = (0..100_000_u32)
            .flat_map(|value| value.wrapping_mul(2_654_435_761).to_le_bytes())
            .collect();
        library[5000] = build as u8;
        let mut info = Vec::new();
        plist::to_writer_xml(
            &mut info,
            &serde_json::json!({
                "CFBundleIdentifier": "dev.stainless.browser",
                "CFBundleExecutable": "Stainless",
                "CFBundleShortVersionString": chromium,
                "CrProductDirName": "Stainless",
                "StainlessVersion": version,
                "StainlessBuild": build,
                "StainlessChannel": "preview",
                "StainlessProfileSchema": 1,
            }),
        )?;
        let mut archive = ZipWriter::new(File::create(folder.join(&name))?);
        let options = SimpleFileOptions::default().unix_permissions(0o644);
        for (path, bytes) in [
            ("Info.plist".to_owned(), info.as_slice()),
            ("unchanged".to_owned(), b"synthetic resource"),
            (format!("Versions/{chromium}/Library"), &library),
        ] {
            archive.start_file(format!("Stainless.app/Contents/{path}"), options)?;
            archive.write_all(bytes)?;
        }
        archive.add_symlink("Stainless.app/Contents/Versions/Current", chromium, options)?;
        archive.finish()?;
        let hash = sha256(&folder.join(&name))?;
        let feed = serde_json::json!({
            "schema_version": 1,
            "product": "stainless",
            "release_tag": format!("stainless-preview-v{version}"),
            "release": {
                "version": version, "build": build, "channel": "preview", "profile_schema": 1
            },
            "os": "macos",
            "arch": "arm64",
            "minimum_macos": "13.0",
            "chromium_revision": "a".repeat(40),
            "chromium_version": chromium,
            "asset": {
                "name": name, "size": folder.join(&name).metadata()?.len(), "sha256": hash
            }
        });
        fs::write(folder.join(FEED_NAME), serde_json::to_vec(&feed)?)?;
        fs::write(folder.join("SHA256SUMS"), format!("{hash}  {name}\n"))?;
        Ok(folder)
    }

    #[test]
    fn patches_update_from_several_versions_with_little_data() -> Result<()> {
        let root = tempfile::tempdir()?;
        let packages = [
            package(root.path(), 1, "156.0.8000.1")?,
            package(root.path(), 2, "157.0.8000.1")?,
            package(root.path(), 3, "157.0.8000.1")?,
        ];
        create_with(&packages[2], &packages[..2], |_, _| Ok(()))?;
        let feed = serde_json::from_slice(&fs::read(packages[2].join(FEED_NAME))?)?;
        let patches = find(&packages[2], &feed)?;
        assert_eq!(
            patches
                .iter()
                .map(|patch| patch.from.build)
                .collect::<Vec<_>>(),
            [1, 2]
        );
        let sums = fs::read_to_string(packages[2].join("SHA256SUMS"))?;
        for patch in &patches {
            assert!(patch.asset.size * 10 < feed.asset.size, "{patch:?}");
            assert!(sums.contains(&patch.asset.sha256));
        }
        // Running it again changes nothing, and older versions cannot be a target.
        create_with(&packages[2], &packages[..2], |_, _| Ok(()))?;
        assert_eq!(find(&packages[2], &feed)?, patches);
        assert!(create_with(&packages[0], &packages[1..2], |_, _| Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn a_signed_package_takes_no_more_patches() -> Result<()> {
        let root = tempfile::tempdir()?;
        let old = package(root.path(), 1, "156.0.8000.1")?;
        let new = package(root.path(), 2, "156.0.8000.1")?;
        fs::write(new.join(SIGNED_FEED_NAME), b"synthetic")?;
        assert!(create_with(&new, &[old], |_, _| Ok(())).is_err());
        Ok(())
    }
}
