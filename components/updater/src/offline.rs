//! Updates from files that the user downloaded, for Macs without a connection to GitHub.

use crate::network::{Payload, Update, offered, save};
use crate::trust::Trust;
use anyhow::{Context, Result, ensure};
use stainless_release::{MAX_METADATA_BYTES, Product, verify_asset};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAX_PATH_BYTES: u64 = 4096;

/// Reads the absolute path of the feed file that the user chose.
pub fn chosen_path(input: impl Read) -> Result<PathBuf> {
    let mut bytes = Vec::new();
    input.take(MAX_PATH_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_PATH_BYTES && !bytes.contains(&0),
        "Invalid update file path"
    );
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(&bytes));
    ensure!(path.is_absolute(), "The update file needs a full path");
    Ok(path)
}

/// Applies the checks of a downloaded update to a feed file and the package beside it. The
/// package is copied into `directory` first, so that it cannot change after the check.
pub fn read(
    feed_file: &Path,
    trust: &Trust,
    current: &Product,
    os_version: &str,
    directory: &Path,
    accept_build: impl Fn(u64) -> Result<()>,
) -> Result<Option<Update>> {
    ensure!(
        trust.requires_signature(),
        "This build of Stainless cannot check signatures, so it does not install updates from files"
    );
    let mut bytes = Vec::new();
    open(feed_file)?
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("Cannot read the update file")?;
    ensure!(
        bytes.len() as u64 <= MAX_METADATA_BYTES,
        "This is not a Stainless update file. Choose {}",
        trust.feed_name()
    );
    let feed = trust.read(&bytes).with_context(|| {
        format!(
            "Cannot use this file. Choose the {} of a newer preview",
            trust.feed_name()
        )
    })?;
    let Some(feed) = offered(feed, current, os_version, "file")? else {
        return Ok(None);
    };
    accept_build(feed.release.build)?;
    // Validating the feed made this a plain file name.
    let package = feed_file.with_file_name(&feed.asset.name);
    let source = open(&package).with_context(|| {
        format!(
            "Put {} in the same folder as the update file",
            feed.asset.name
        )
    })?;
    ensure!(
        source.metadata()?.len() == feed.asset.size,
        "{} has the wrong size. Download it again",
        feed.asset.name
    );
    let payload = directory.join("update.zip");
    save(source, feed.asset.size, &payload)?;
    verify_asset(&payload, &feed.asset)
        .with_context(|| format!("{} is damaged or was changed", feed.asset.name))?;
    Ok(Some(Update {
        feed,
        payload: Payload::Package(payload),
        mirror: None,
    }))
}

fn open(path: &Path) -> Result<File> {
    let file = File::options()
        .read(true)
        // A pipe must fail instead of blocking the updater.
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Cannot open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a file",
        path.display()
    );
    Ok(file)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::network::tests::signed::{keys, now, pair, statement};
    use stainless_release::sha256;
    use stainless_release::signing::Statement;
    use std::fs;

    const PACKAGE: &[u8] = b"synthetic package";

    struct Files {
        folder: tempfile::TempDir,
        state: tempfile::TempDir,
        work: tempfile::TempDir,
        statement: Statement,
    }

    impl Files {
        fn new(build: u64) -> Result<Self> {
            let statement = statement(build, now());
            let mut files = Self {
                folder: tempfile::tempdir()?,
                state: tempfile::tempdir()?,
                work: tempfile::tempdir()?,
                statement,
            };
            fs::write(files.package(), PACKAGE)?;
            files.statement.feed.asset.size = PACKAGE.len() as u64;
            files.statement.feed.asset.sha256 = sha256(&files.package())?;
            files.sign(1)?;
            Ok(files)
        }

        // Browsers rename repeated downloads, so the name must not matter.
        fn feed(&self) -> PathBuf {
            self.folder.path().join("stainless-preview.signed (1).json")
        }

        fn package(&self) -> PathBuf {
            self.folder.path().join(&self.statement.feed.asset.name)
        }

        fn sign(&self, key: u8) -> Result<()> {
            Ok(fs::write(self.feed(), self.statement.sign(&[pair(key)])?)?)
        }

        fn read(&self, current: &Product) -> Result<Option<Update>> {
            let trust = Trust::new(Some(keys()), self.state.path());
            let work = tempfile::tempdir_in(self.work.path())?.keep();
            read(&self.feed(), &trust, current, "26.0", &work, |build| {
                ensure!(build != 66, "rolled back");
                Ok(())
            })
        }

        fn refusal(&self) -> String {
            format!("{:#}", self.read(&installed(1)).unwrap_err())
        }
    }

    fn installed(build: u64) -> Product {
        statement(build, now()).feed.release
    }

    #[test]
    fn a_signed_file_and_its_package_are_accepted_and_copied() -> Result<()> {
        let files = Files::new(2)?;
        let update = files.read(&installed(1))?.context("No update")?;
        assert_eq!(update.feed.release.build, 2);
        fs::write(files.package(), b"changed afterwards")?;
        assert_eq!(fs::read(update.payload.package())?, PACKAGE);
        Ok(())
    }

    #[test]
    fn the_installed_version_is_not_an_update_and_an_older_one_is_refused() -> Result<()> {
        let files = Files::new(2)?;
        assert!(files.read(&installed(2))?.is_none());
        let error = format!("{:#}", files.read(&installed(3)).unwrap_err());
        assert!(error.contains("This file is out of date"), "{error}");
        Ok(())
    }

    #[test]
    fn changed_missing_or_unsafe_files_are_refused() -> Result<()> {
        let files = Files::new(2)?;
        fs::write(files.package(), b"synthetic pack4ge")?;
        assert!(files.refusal().contains("is damaged or was changed"));
        fs::write(files.package(), b"short")?;
        assert!(files.refusal().contains("wrong size"));
        fs::remove_file(files.package())?;
        assert!(files.refusal().contains("in the same folder"));
        fs::create_dir(files.package())?;
        assert!(files.refusal().contains("is not a file"));

        files.sign(3)?;
        assert!(files.refusal().contains("not signed by a trusted"));
        fs::write(files.feed(), serde_json::to_vec(&files.statement.feed)?)?;
        assert!(
            files
                .refusal()
                .contains("Choose the stainless-preview.signed.json")
        );
        fs::write(files.feed(), vec![b' '; MAX_METADATA_BYTES as usize + 1])?;
        assert!(files.refusal().contains("not a Stainless update file"));
        assert_eq!(fs::read_dir(files.state.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn expired_replayed_and_rolled_back_files_are_refused() -> Result<()> {
        let mut files = Files::new(2)?;
        files.statement.issued = 1;
        files.statement.expires = 2;
        files.sign(1)?;
        assert!(files.refusal().contains("expired"), "{}", files.refusal());

        let files = Files::new(2)?;
        Trust::new(Some(keys()), files.state.path())
            .read(&statement(3, now()).sign(&[pair(1)])?)?;
        assert!(
            files
                .refusal()
                .contains("older than this Mac has already seen")
        );

        assert!(Files::new(66)?.refusal().contains("rolled back"));
        Ok(())
    }

    #[test]
    fn a_build_without_keys_never_installs_from_files() -> Result<()> {
        let files = Files::new(2)?;
        let trust = Trust::new(None, files.state.path());
        let work = files.work.path();
        let result = read(&files.feed(), &trust, &installed(1), "26.0", work, |_| {
            Ok(())
        });
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("cannot check signatures")
        );
        Ok(())
    }

    #[test]
    fn a_pipe_does_not_block_and_paths_must_be_full() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let pipe = folder.path().join("pipe");
        let _exclusive = crate::no_other_process_starts();
        ensure!(
            std::process::Command::new("/usr/bin/mkfifo")
                .arg(&pipe)
                .status()?
                .success()
        );
        assert!(
            open(&pipe)
                .unwrap_err()
                .to_string()
                .contains("is not a file")
        );
        assert_eq!(
            chosen_path("/a b/ü.json".as_bytes())?,
            Path::new("/a b/ü.json")
        );
        for invalid in [
            "",
            "relative.json",
            "/a\0b",
            &format!("/{}", "a".repeat(5000)),
        ] {
            assert!(chosen_path(invalid.as_bytes()).is_err());
        }
        Ok(())
    }
}
