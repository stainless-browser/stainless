//! Creates passphrase-protected update keys and signs packages. See docs/update-signing.md.

use crate::update_patches;
use anyhow::{Context, Result, ensure};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::pbkdf2;
use aws_lc_rs::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use stainless_release::signing::{Keys, Patches, Policy, Statement, from_hex, hex, public_key};
use stainless_release::{FEED_NAME, PATCHES_NAME, SIGNED_FEED_NAME, UpdateFeed, sha256};
use std::ffi::{CString, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::NonZeroU32;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const SEED_LEN: usize = 32;
const SALT_LEN: usize = 16;
const ITERATIONS: u32 = 1_000_000;
const MIN_PASSPHRASE: usize = 14;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    schema_version: u32,
    purpose: String,
    public_key: String,
    kdf: String,
    iterations: u32,
    salt: String,
    cipher: String,
    nonce: String,
    encrypted_seed: String,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    aws_lc_rs::rand::fill(&mut bytes)
        .ok()
        .context("The system random number generator failed")?;
    Ok(bytes)
}

fn cipher(passphrase: &str, salt: &[u8], iterations: u32) -> Result<LessSafeKey> {
    let mut key = Zeroizing::new([0; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).context("Invalid key file")?,
        salt,
        passphrase.as_bytes(),
        &mut *key,
    );
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &*key)
            .ok()
            .context("Cannot prepare the key cipher")?,
    ))
}

impl KeyFile {
    fn seal(seed: &[u8; SEED_LEN], passphrase: &str) -> Result<Self> {
        ensure!(
            passphrase.chars().count() >= MIN_PASSPHRASE,
            "Use a passphrase of at least {MIN_PASSPHRASE} characters"
        );
        let public_key = public_key(&pair(seed)?);
        let (salt, nonce) = (random::<SALT_LEN>()?, random::<NONCE_LEN>()?);
        let mut sealed = Zeroizing::new(seed.to_vec());
        cipher(passphrase, &salt, ITERATIONS)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(public_key.as_bytes()),
                &mut *sealed,
            )
            .ok()
            .context("Cannot encrypt the update key")?;
        Ok(Self {
            schema_version: 1,
            purpose: "stainless-update-signing".into(),
            public_key,
            kdf: "pbkdf2-hmac-sha256".into(),
            iterations: ITERATIONS,
            salt: hex(&salt),
            cipher: "aes-256-gcm".into(),
            nonce: hex(&nonce),
            encrypted_seed: hex(&sealed),
        })
    }

    fn read(path: &Path) -> Result<Self> {
        let metadata = path
            .symlink_metadata()
            .with_context(|| format!("Cannot read the update key {}", path.display()))?;
        ensure!(metadata.is_file(), "{} is not a file", path.display());
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "Other users can read {}; run chmod 600 on it",
            path.display()
        );
        let file: Self = serde_json::from_slice(&fs::read(path)?)
            .with_context(|| format!("{} is not a Stainless update key", path.display()))?;
        ensure!(
            file.schema_version == 1
                && file.purpose == "stainless-update-signing"
                && file.kdf == "pbkdf2-hmac-sha256"
                && file.cipher == "aes-256-gcm"
                && (ITERATIONS..=10 * ITERATIONS).contains(&file.iterations),
            "{} has an unsupported format",
            path.display()
        );
        Ok(file)
    }

    fn open(&self, passphrase: &str) -> Result<Ed25519KeyPair> {
        let nonce: [u8; NONCE_LEN] = from_hex(&self.nonce, NONCE_LEN)?
            .try_into()
            .ok()
            .context("Invalid key file")?;
        let mut sealed = Zeroizing::new(from_hex(
            &self.encrypted_seed,
            SEED_LEN + AES_256_GCM.tag_len(),
        )?);
        let seed = cipher(
            passphrase,
            &from_hex(&self.salt, SALT_LEN)?,
            self.iterations,
        )?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(self.public_key.as_bytes()),
            &mut sealed,
        )
        .ok()
        .context("Wrong passphrase, or a damaged key file")?;
        let pair = pair(seed)?;
        ensure!(
            public_key(&pair) == self.public_key,
            "The key file's public key does not match"
        );
        Ok(pair)
    }
}

fn pair(seed: &[u8]) -> Result<Ed25519KeyPair> {
    Ed25519KeyPair::from_seed_unchecked(seed)
        .ok()
        .context("Cannot load the update key")
}

/// Asks on the terminal without echo. The passphrase never comes from arguments, the
/// environment or a pipe, where logs and other processes could see it.
pub(crate) fn ask(prompt: &str) -> Result<Zeroizing<String>> {
    const REQUIRE_TTY: libc::c_int = 0x02;
    unsafe extern "C" {
        fn readpassphrase(
            prompt: *const libc::c_char,
            buffer: *mut libc::c_char,
            size: libc::size_t,
            flags: libc::c_int,
        ) -> *mut libc::c_char;
    }
    let prompt = CString::new(prompt)?;
    let mut buffer = Zeroizing::new([0_u8; 1024]);
    // SAFETY: the buffer is writable for its full length and the prompt is NUL-terminated.
    let result = unsafe {
        readpassphrase(
            prompt.as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            REQUIRE_TTY,
        )
    };
    ensure!(
        !result.is_null(),
        "Cannot ask for the passphrase; run this in a terminal"
    );
    let length = buffer
        .iter()
        .position(|byte| *byte == 0)
        .context("The passphrase is too long")?;
    Ok(Zeroizing::new(
        std::str::from_utf8(&buffer[..length])
            .context("The passphrase is not UTF-8")?
            .to_owned(),
    ))
}

fn role(key: &str, keys: Option<&Keys>) -> &'static str {
    match keys {
        Some(keys) if keys.release == key => "the pinned release key",
        Some(keys) if keys.recovery == key => "the pinned recovery key",
        _ => "not pinned in this source",
    }
}

fn write_key(path: &Path, seed: &[u8; SEED_LEN], passphrase: &str) -> Result<String> {
    let parent = std::path::absolute(path)?
        .parent()
        .context("Expected a key file path")?
        .canonicalize()
        .context("The key's folder does not exist")?;
    ensure!(
        !parent
            .ancestors()
            .any(|folder| folder.join(".git").exists()),
        "Keep update keys outside Git checkouts"
    );
    let file = KeyFile::seal(seed, passphrase)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("Cannot create {}", path.display()))?;
    output.write_all(&serde_json::to_vec_pretty(&file)?)?;
    output.sync_all()?;
    // Prove that the stored copy works before anyone pins its public key.
    KeyFile::read(path)?.open(passphrase)?;
    Ok(file.public_key)
}

pub(super) fn execute(arguments: &[OsString]) -> Result<()> {
    let usage = "Use update-key create PATH or update-key check PATH";
    let [action, path] = arguments else {
        anyhow::bail!(usage);
    };
    let path = Path::new(path);
    match action.to_str() {
        Some("create") => {
            ensure!(!path.exists(), "{} already exists", path.display());
            let passphrase = ask("New passphrase: ")?;
            ensure!(
                *passphrase == *ask("Repeat the passphrase: ")?,
                "The passphrases differ; no key was created"
            );
            let key = write_key(path, &Zeroizing::new(random()?), &passphrase)?;
            println!("Created {}\nPublic key: {key}", path.display());
        }
        Some("check") => {
            let pair = KeyFile::read(path)?.open(&ask("Passphrase: ")?)?;
            let key = public_key(&pair);
            println!(
                "The passphrase opens {}: {}\nPublic key: {key}",
                path.display(),
                role(&key, Policy::source()?.keys()?.as_ref())
            );
        }
        _ => anyhow::bail!(usage),
    }
    Ok(())
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// Checks a package's signed feed against the source's policy. False means that no keys are
/// pinned yet, so the package is unsigned.
pub(super) fn verify(directory: &Path, feed: &UpdateFeed) -> Result<bool> {
    verify_with(&Policy::source()?, directory, feed, now()?)
}

fn verify_with(policy: &Policy, directory: &Path, feed: &UpdateFeed, now: u64) -> Result<bool> {
    let path = directory.join(SIGNED_FEED_NAME);
    let Some(keys) = policy.keys()? else {
        ensure!(
            !path.exists(),
            "The package has {SIGNED_FEED_NAME}, but this source pins no update keys"
        );
        return Ok(false);
    };
    let bytes = fs::read(&path).with_context(|| {
        format!("Package lacks {SIGNED_FEED_NAME}; run ./tools/stainless sign-update")
    })?;
    let statement = Statement::verify(&bytes, &keys, &[], now)?;
    ensure!(
        statement.feed == *feed,
        "{SIGNED_FEED_NAME} and {FEED_NAME} describe different releases"
    );
    ensure!(
        statement.security_floor == policy.security_floor
            && statement.revoked_keys == policy.revoked_keys,
        "{SIGNED_FEED_NAME} does not match components/release/update-trust.json"
    );
    let patches = update_patches::find(directory, feed)?;
    let path = directory.join(PATCHES_NAME);
    if path.exists() || !patches.is_empty() {
        let bytes = fs::read(&path).with_context(|| format!("Package lacks {PATCHES_NAME}"))?;
        ensure!(
            Patches::verify(&bytes, &keys, &[], feed)?.patches == patches,
            "{PATCHES_NAME} does not match the package's patches"
        );
    }
    Ok(true)
}

pub(super) fn sign_package(directory: &Path, paths: &[PathBuf]) -> Result<()> {
    let policy = Policy::source()?;
    let keys = policy.keys()?.context(
        "This source pins no update keys, so its updater cannot check a signature. See docs/update-signing.md",
    )?;
    let feed: UpdateFeed = serde_json::from_slice(&fs::read(directory.join(FEED_NAME))?)?;
    if directory.join(SIGNED_FEED_NAME).exists() {
        verify(directory, &feed).with_context(|| {
            format!("{SIGNED_FEED_NAME} is not valid; delete it to sign the package again")
        })?;
        println!("The package is already signed. Delete {SIGNED_FEED_NAME} to sign it again.");
        return Ok(());
    }
    let files = paths
        .iter()
        .map(|path| KeyFile::read(path))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        files
            .iter()
            .any(|file| file.public_key == keys.release || file.public_key == keys.recovery),
        "None of these keys is pinned in this source"
    );
    let mut pairs = Vec::new();
    for (file, path) in files.iter().zip(paths) {
        let prompt = format!(
            "Passphrase for {} ({}): ",
            path.display(),
            role(&file.public_key, Some(&keys))
        );
        pairs.push(file.open(&ask(&prompt)?)?);
    }
    sign_with(&policy, directory, &pairs, now()?)?;
    println!("Signed {}", directory.join(SIGNED_FEED_NAME).display());
    Ok(())
}

fn sign_with(policy: &Policy, directory: &Path, pairs: &[Ed25519KeyPair], now: u64) -> Result<()> {
    let feed: UpdateFeed = serde_json::from_slice(&fs::read(directory.join(FEED_NAME))?)?;
    feed.validate()?;
    stainless_release::verify_asset(&directory.join(&feed.asset.name), &feed.asset)?;
    // The signed feed comes last, because its presence means that signing was completed.
    let patches = update_patches::find(directory, &feed)?;
    let signed_patches = directory.join(PATCHES_NAME);
    if !patches.is_empty() {
        replace(
            &signed_patches,
            &Patches::new(feed.clone(), patches.clone()).sign(pairs)?,
        )?;
    }
    let signed = directory.join(SIGNED_FEED_NAME);
    let bytes = Statement::new(feed.clone(), policy, now).sign(pairs)?;
    replace(&signed, &bytes)?;
    if let Err(error) = verify_with(policy, directory, &feed, now) {
        fs::remove_file(&signed)?;
        return Err(error).context("The new signature does not verify, so it was removed");
    }
    if !patches.is_empty() {
        record_checksum(directory, PATCHES_NAME)?;
    }
    record_checksum(directory, SIGNED_FEED_NAME)
}

/// Adds or replaces a file's line in the package's SHA256SUMS.
pub(super) fn record_checksum(directory: &Path, file: &str) -> Result<()> {
    let sums = directory.join("SHA256SUMS");
    let name = format!("  {file}");
    let mut lines: Vec<_> = fs::read_to_string(&sums)?
        .lines()
        .filter(|line| !line.ends_with(&name))
        .map(str::to_owned)
        .collect();
    lines.push(format!("{}{name}", sha256(&directory.join(file))?));
    lines.sort_by(|left, right| left[64..].cmp(&right[64..]));
    replace(&sums, (lines.join("\n") + "\n").as_bytes())
}

fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("Missing folder")?)?;
    file.write_all(bytes)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &str = "synthetic passphrase";
    const NOW: u64 = 1_800_000_000;

    fn policy(floor: u64) -> Policy {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "release_key": public_key(&pair(&[1; 32]).unwrap()),
            "recovery_key": public_key(&pair(&[2; 32]).unwrap()),
            "security_floor": floor,
            "revoked_keys": []
        }))
        .unwrap()
    }

    fn package() -> Result<(tempfile::TempDir, UpdateFeed)> {
        let directory = tempfile::tempdir()?;
        let name = "Stainless-0.1.0-preview.2-macos-arm64.zip";
        fs::write(directory.path().join(name), b"abc")?;
        let hash = sha256(&directory.path().join(name))?;
        let feed: UpdateFeed = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "product": "stainless",
            "release_tag": "stainless-preview-v0.1.0-preview.2",
            "release": {
                "version": "0.1.0-preview.2", "build": 2, "channel": "preview",
                "profile_schema": 1
            },
            "os": "macos",
            "arch": "arm64",
            "minimum_macos": "13.0",
            "chromium_revision": "a".repeat(40),
            "chromium_version": "156.0.8000.1",
            "asset": {"name": name, "size": 3, "sha256": hash}
        }))?;
        fs::write(directory.path().join(FEED_NAME), serde_json::to_vec(&feed)?)?;
        let sums = format!("{hash}  {name}\n{}  zz.txt\n", "0".repeat(64));
        fs::write(directory.path().join("SHA256SUMS"), sums)?;
        Ok((directory, feed))
    }

    #[test]
    fn key_files_are_private_encrypted_and_need_their_passphrase() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("release.key");
        let key = write_key(&path, &[1; 32], PASSPHRASE)?;
        assert_eq!(key, public_key(&pair(&[1; 32])?));
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
        assert!(!fs::read_to_string(&path)?.contains(&hex(&[1; 32])));
        let file = KeyFile::read(&path)?;
        assert!(file.open("another passphrase").is_err());
        assert!(write_key(&path, &[2; 32], PASSPHRASE).is_err());
        assert_eq!(KeyFile::read(&path)?.public_key, key);
        assert!(write_key(&directory.path().join("weak.key"), &[1; 32], "short").is_err());

        let mut renamed: KeyFile = serde_json::from_slice(&fs::read(&path)?)?;
        renamed.public_key = public_key(&pair(&[2; 32])?);
        assert!(renamed.open(PASSPHRASE).is_err());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(KeyFile::read(&path).is_err());
        fs::create_dir(directory.path().join(".git"))?;
        assert!(write_key(&directory.path().join("in-git.key"), &[1; 32], PASSPHRASE).is_err());
        Ok(())
    }

    #[test]
    fn a_signed_package_verifies_until_its_feed_policy_or_signature_changes() -> Result<()> {
        let (directory, feed) = package()?;
        let root = directory.path();
        assert!(verify_with(&policy(0), root, &feed, NOW).is_err());
        sign_with(&policy(0), root, &[pair(&[1; 32])?], NOW)?;
        assert!(verify_with(&policy(0), root, &feed, NOW)?);
        let first = fs::read_to_string(root.join("SHA256SUMS"))?;
        assert_eq!(first.lines().count(), 3);
        assert!(first.contains(&sha256(&root.join(SIGNED_FEED_NAME))?));
        // Signing again replaces the checksum instead of adding a second one.
        sign_with(&policy(0), root, &[pair(&[2; 32])?], NOW + 1)?;
        let second = fs::read_to_string(root.join("SHA256SUMS"))?;
        assert!(second.lines().count() == 3 && second != first);

        assert!(verify_with(&policy(2), root, &feed, NOW + 1).is_err());
        let mut other = feed.clone();
        other.minimum_macos = "14.0".into();
        assert!(verify_with(&policy(0), root, &other, NOW + 1).is_err());

        assert!(sign_with(&policy(0), root, &[pair(&[9; 32])?], NOW).is_err());
        assert!(!root.join(SIGNED_FEED_NAME).exists());
        Ok(())
    }

    #[test]
    fn a_changed_payload_is_not_signed() -> Result<()> {
        let (directory, feed) = package()?;
        fs::write(directory.path().join(&feed.asset.name), b"abd")?;
        assert!(sign_with(&policy(0), directory.path(), &[pair(&[1; 32])?], NOW).is_err());
        assert!(!directory.path().join(SIGNED_FEED_NAME).exists());
        Ok(())
    }
}
