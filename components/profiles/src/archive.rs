//! One encrypted file with a whole profile. Inside the age file is a tar file: first a list of
//! everything with its SHA-256, then the files in that order.

use crate::backups::{Entry, MAX_BACKUP_METADATA_BYTES, inventory};
use crate::{BrowserIdentity, ProfileId, ProfileMetadata, Store, age, app, files, safe_storage};
use anyhow::{Context, Result, anyhow, ensure};
use aws_lc_rs::digest;
use serde::{Deserialize, Serialize};
use stainless_audit::Keychain;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const ARCHIVE_VERSION: u32 = 1;
const MANIFEST: &str = "stainless-backup.json";
const DATA: &str = "data";
/// Trusts no program, so macOS asks when the browser reads a restored key for the first time.
pub(crate) const ASK_FIRST: &str = "";
/// As for the vault's passphrase and its exports.
pub const MIN_PASSPHRASE: usize = 12;

/// What to back up.
pub enum ArchiveSource {
    Managed(ProfileId),
    /// The profile that Stainless uses without the chooser, and the app that used it last.
    Main(PathBuf),
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    created_unix_seconds: u64,
    label: String,
    browser: BrowserIdentity,
    bytes: u64,
    keychain_keys: Vec<safe_storage::Key>,
    entries: Vec<Entry>,
}

/// What a backup says about itself. Reading it does not check the files.
#[derive(Debug, Serialize)]
pub struct ArchivePreview {
    pub created_unix_seconds: u64,
    pub label: String,
    pub browser: BrowserIdentity,
    pub files: usize,
    pub bytes: u64,
    /// The folders of Chromium's own profiles in it.
    pub chromium_profiles: Vec<String>,
    pub has_vault: bool,
    /// The Keychain keys of its cookies and saved passwords, and how many are not in it.
    pub keychain_keys: usize,
    pub missing_keychain_keys: usize,
}

impl Manifest {
    fn validate(&self) -> Result<()> {
        crate::validate_label(&self.label)?;
        self.browser.validate()?;
        for key in &self.keychain_keys {
            key.validate()?;
        }
        for entry in &self.entries {
            ensure!(
                entry.path().components().next().is_some()
                    && entry
                        .path()
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "The backup names a file outside its profile"
            );
        }
        Ok(())
    }

    fn preview(&self) -> ArchivePreview {
        let included = self
            .keychain_keys
            .iter()
            .filter(|key| key.is_included())
            .count();
        let paths = || self.files().map(|(path, _)| path);
        ArchivePreview {
            created_unix_seconds: self.created_unix_seconds,
            label: self.label.clone(),
            browser: self.browser.clone(),
            files: paths().count(),
            bytes: self.bytes,
            chromium_profiles: paths()
                .filter(|path| path.file_name().is_some_and(|name| name == "Preferences"))
                .filter_map(|path| Some(path.parent()?.to_str()?.to_owned()))
                .filter(|folder| !folder.is_empty() && !folder.contains('/'))
                .collect(),
            keychain_keys: included,
            missing_keychain_keys: self.keychain_keys.len() - included,
            has_vault: paths().any(|path| {
                path.file_name()
                    .is_some_and(|name| name == "Stainless Vault")
            }),
        }
    }

    fn files(&self) -> impl Iterator<Item = (&Path, &str)> {
        self.entries.iter().filter_map(|entry| match entry {
            Entry::File { path, sha256 } => Some((path.as_path(), sha256.as_str())),
            Entry::Directory { .. } => None,
        })
    }
}

/// Passes everything on and remembers its hash and length.
struct Hashing<T> {
    inner: T,
    context: digest::Context,
    bytes: u64,
}

impl<T> Hashing<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            context: digest::Context::new(&digest::SHA256),
            bytes: 0,
        }
    }

    fn sha256(self) -> String {
        self.context
            .finish()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

impl<T: Read> Read for Hashing<T> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(output)?;
        self.context.update(&output[..count]);
        self.bytes += count as u64;
        Ok(count)
    }
}

fn header(kind: tar::EntryType, size: u64, modified: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(if kind.is_dir() { 0o700 } else { 0o600 });
    header.set_size(size);
    header.set_mtime(modified);
    header
}

fn write(output: impl Write, manifest: &Manifest, source: &Path) -> Result<()> {
    let mut archive = tar::Builder::new(output);
    let modified = manifest.created_unix_seconds;
    // It may have the Keychain keys.
    let text = Zeroizing::new(serde_json::to_vec(manifest)?);
    ensure!(
        text.len() as u64 <= MAX_BACKUP_METADATA_BYTES,
        "The profile has too many files for one backup"
    );
    archive.append_data(
        &mut header(tar::EntryType::Regular, text.len() as u64, modified),
        MANIFEST,
        text.as_slice(),
    )?;
    let mut bytes = 0;
    for entry in &manifest.entries {
        let name = Path::new(DATA).join(entry.path());
        match entry {
            Entry::Directory { .. } => archive.append_data(
                &mut header(tar::EntryType::Directory, 0, modified),
                name,
                io::empty(),
            )?,
            Entry::File { path, sha256 } => {
                let file = files::open_file(&source.join(path))?;
                let size = file.metadata()?.len();
                let mut input = Hashing::new(file.take(size));
                archive.append_data(
                    &mut header(tar::EntryType::Regular, size, modified),
                    name,
                    &mut input,
                )?;
                bytes += size;
                ensure!(
                    input.bytes == size && input.sha256() == *sha256,
                    "The profile changed during the backup"
                );
            }
        }
    }
    ensure!(
        bytes == manifest.bytes,
        "The profile changed during the backup"
    );
    archive.finish()?;
    Ok(())
}

type Decrypted = age::Reader<BufReader<File>>;

fn open(file: &Path, passphrase: &str) -> Result<tar::Archive<Decrypted>> {
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(file)
        .context("Cannot open the backup")?;
    ensure!(input.metadata()?.is_file(), "The backup is not a file");
    Ok(tar::Archive::new(age::Reader::new(
        BufReader::new(input),
        passphrase,
    )?))
}

fn next<'a, R: Read>(entries: &mut tar::Entries<'a, R>) -> Result<tar::Entry<'a, R>> {
    entries
        .next()
        .context("The backup ends too early")?
        .context("The backup is damaged")
}

fn read_manifest(entries: &mut tar::Entries<'_, impl Read>) -> Result<Manifest> {
    let entry = next(entries)?;
    ensure!(
        entry.header().entry_type().is_file()
            && entry.path_bytes().as_ref() == MANIFEST.as_bytes()
            && entry.size() <= MAX_BACKUP_METADATA_BYTES,
        "This is not a backup of a Stainless profile"
    );
    let mut text = Zeroizing::new(Vec::new());
    entry
        .take(MAX_BACKUP_METADATA_BYTES)
        .read_to_end(&mut text)?;
    #[derive(Deserialize)]
    struct Version {
        schema_version: u32,
    }
    let version: Version = serde_json::from_slice(&text).context("The backup's list is damaged")?;
    ensure!(
        version.schema_version == ARCHIVE_VERSION,
        "This backup needs a newer Stainless"
    );
    let manifest: Manifest =
        serde_json::from_slice(&text).context("The backup's list is damaged")?;
    manifest.validate()?;
    Ok(manifest)
}

/// Reads the whole backup and compares it with its list. Writes the files if there is a place
/// for them, which must not exist yet.
fn read(
    archive: &mut tar::Archive<Decrypted>,
    accept: impl FnOnce(&Manifest) -> Result<Option<PathBuf>>,
) -> Result<Manifest> {
    let mut entries = archive.entries()?;
    let manifest = read_manifest(&mut entries)?;
    let destination = accept(&manifest)?;
    let create_directory = |path: &Path| fs::DirBuilder::new().mode(0o700).create(path);
    if let Some(destination) = &destination {
        create_directory(destination)?;
    }
    let mut bytes = 0;
    for expected in &manifest.entries {
        let entry = next(&mut entries)?;
        ensure!(
            entry
                .path()?
                .components()
                .eq(Path::new(DATA).join(expected.path()).components()),
            "The backup's files do not match its list"
        );
        let output = destination.as_ref().map(|path| path.join(expected.path()));
        let kind = entry.header().entry_type();
        match expected {
            Entry::Directory { .. } => {
                ensure!(kind.is_dir(), "The backup's files do not match its list");
                if let Some(output) = output {
                    create_directory(&output)?;
                }
            }
            Entry::File { sha256, .. } => {
                ensure!(kind.is_file(), "The backup's files do not match its list");
                bytes += entry.size();
                ensure!(
                    bytes <= manifest.bytes,
                    "The backup's files do not match its list"
                );
                let mut input = Hashing::new(entry);
                if let Some(output) = output {
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(output)?;
                    io::copy(&mut input, &mut file)?;
                    file.sync_all()?;
                } else {
                    io::copy(&mut input, &mut io::sink())?;
                }
                ensure!(input.sha256() == *sha256, "A file in the backup is damaged");
            }
        }
    }
    ensure!(
        bytes == manifest.bytes && entries.next().is_none(),
        "The backup's files do not match its list"
    );
    Ok(manifest)
}

/// Reads and checks a backup up to its last byte.
fn read_all(
    file: &Path,
    passphrase: &str,
    accept: impl FnOnce(&Manifest) -> Result<Option<PathBuf>>,
) -> Result<Manifest> {
    let mut archive = open(file, passphrase)?;
    let manifest = read(&mut archive, accept)?;
    // A cut file is only noticed at its end.
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
    Ok(manifest)
}

/// Shows what is in a backup, without writing anything.
pub fn preview(file: &Path, passphrase: &str) -> Result<ArchivePreview> {
    let mut archive = open(file, passphrase)?;
    Ok(read_manifest(&mut archive.entries()?)?.preview())
}

impl Store {
    /// Writes a new encrypted file with the whole profile, and reads it back to check it. With a
    /// Keychain it also has the keys of the cookies and saved passwords.
    pub fn export(
        &self,
        source: &ArchiveSource,
        file: &Path,
        passphrase: &str,
        keychain: Option<&Keychain>,
    ) -> Result<ArchivePreview> {
        let _installation = self.installation_lock(true)?;
        self.export_locked(source, file, passphrase, keychain, age::WORK_FACTOR)
    }

    pub(crate) fn export_locked(
        &self,
        source: &ArchiveSource,
        file: &Path,
        passphrase: &str,
        keychain: Option<&Keychain>,
        work_factor: u8,
    ) -> Result<ArchivePreview> {
        ensure!(
            passphrase.chars().count() >= MIN_PASSPHRASE,
            "Use a passphrase of at least {MIN_PASSPHRASE} characters"
        );
        let file = std::path::absolute(file)?;
        ensure!(
            fs::symlink_metadata(&file).is_err_and(|error| error.kind() == io::ErrorKind::NotFound),
            "Choose a new file. There is already one with this name"
        );
        let folder = file.parent().context("Choose a file in a folder")?;

        self.check_update_transaction()?;
        let _registry = self.registry_lock(false)?;
        let (_owner, label, browser, data) = match source {
            ArchiveSource::Managed(id) => {
                let profile = self
                    .registry()?
                    .profiles
                    .into_iter()
                    .find(|profile| profile.id == *id)
                    .context("Unknown profile")?;
                let owner = self.profile_lock(id)?;
                let data = self.data_for_backup(&profile)?;
                let browser = profile
                    .last_browser
                    .context("This profile was never used, so there is nothing to back up")?;
                (Some(owner), profile.label, browser, data)
            }
            ArchiveSource::Main(app) => {
                let (_, browser) = app::identity(app)?;
                (
                    None,
                    "Stainless".to_owned(),
                    browser.clone(),
                    self.main_data(&browser)?,
                )
            }
        };
        ensure!(
            !fs::canonicalize(folder)
                .context("Cannot use the folder of the backup")?
                .starts_with(fs::canonicalize(&data)?),
            "Save the backup outside the profile"
        );
        let entries = inventory(&data, true)?;
        let manifest = Manifest {
            schema_version: ARCHIVE_VERSION,
            created_unix_seconds: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_secs(),
            label,
            browser,
            bytes: entries
                .iter()
                .filter(|entry| matches!(entry, Entry::File { .. }))
                .map(|entry| Ok(fs::symlink_metadata(data.join(entry.path()))?.len()))
                .sum::<Result<u64>>()?,
            keychain_keys: safe_storage::collect(&data, keychain)?,
            entries,
        };
        manifest.validate()?;

        // Removed again if anything fails.
        let mut temporary = tempfile::Builder::new()
            .prefix(".stainless-backup-")
            .tempfile_in(folder)
            .map_err(|error| {
                anyhow!("Cannot write to the folder of the backup: {}", error.kind())
            })?;
        let mut output = age::Writer::new(
            BufWriter::new(temporary.as_file_mut()),
            passphrase,
            work_factor,
        )?;
        write(&mut output, &manifest, &data)?;
        drop(output.finish()?);
        temporary.as_file().sync_all()?;
        ensure!(
            inventory(&data, true)? == manifest.entries,
            "The profile changed during the backup"
        );
        ensure!(
            read_all(temporary.path(), passphrase, |_| Ok(None))? == manifest,
            "The backup does not match the profile"
        );
        temporary
            .persist_noclobber(&file)
            .map_err(|error| error.error)
            .context("Cannot save the backup")?;
        File::open(folder)?.sync_all()?;
        Ok(manifest.preview())
    }

    /// Restores a backup as a new profile, and adds its keys to the Keychain. Existing profiles
    /// and keys are not changed.
    pub fn import(
        &self,
        file: &Path,
        passphrase: &str,
        label: &str,
        browser: Option<&BrowserIdentity>,
        keychain: &Keychain,
    ) -> Result<ProfileMetadata> {
        let _installation = self.installation_lock(true)?;
        self.import_locked(file, passphrase, label, browser, keychain, ASK_FIRST)
    }

    pub(crate) fn import_locked(
        &self,
        file: &Path,
        passphrase: &str,
        label: &str,
        browser: Option<&BrowserIdentity>,
        keychain: &Keychain,
        trusted: &str,
    ) -> Result<ProfileMetadata> {
        crate::validate_label(label)?;
        self.check_update_transaction()?;
        let _registry = self.registry_lock(true)?;
        let registry = self.registry_for_creation()?;
        let mut created = None;
        let result = read_all(file, passphrase, |manifest| {
            if let Some(browser) = browser {
                browser
                    .ensure_not_older_than(&manifest.browser)
                    .context("This backup was made with a newer Stainless. Update first")?;
            }
            let (_, directory) = created.insert(self.allocate_profile(label)?);
            Ok(Some(directory.join(DATA)))
        })
        .and_then(|manifest| {
            let (_, directory) = created.as_ref().context("The backup was not read")?;
            ensure!(
                inventory(&directory.join(DATA), false)? == manifest.entries,
                "The restored profile does not match its backup"
            );
            safe_storage::restore(
                &directory.join(DATA),
                &manifest.keychain_keys,
                keychain,
                trusted,
            )?;
            for entry in &manifest.entries {
                if matches!(entry, Entry::Directory { .. }) {
                    File::open(directory.join(DATA).join(entry.path()))?.sync_all()?;
                }
            }
            File::open(directory.join(DATA))?.sync_all()?;
            Ok(manifest)
        });
        match (result, created) {
            (Ok(manifest), Some((mut profile, directory))) => {
                profile.last_browser = Some(manifest.browser);
                self.register_profile(registry, profile, &directory)
            }
            (Err(error), Some((_, directory))) => {
                // Nothing refers to it yet, and it has decrypted files.
                if let Err(cleanup) = fs::remove_dir_all(&directory) {
                    return Err(error).with_context(|| {
                        format!(
                            "The unfinished copy at {} could not be deleted: {cleanup}",
                            directory.display()
                        )
                    });
                }
                Err(error)
            }
            (Err(error), None) => Err(error),
            (Ok(_), None) => anyhow::bail!("The backup was not read"),
        }
    }
}

#[cfg(test)]
mod tests;
