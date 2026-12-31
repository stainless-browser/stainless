//! Reads the encrypted history of a closed browser. This doesn't share code with the browser, so
//! it also checks the format.

use super::always_incognito::rows;
use super::decrypt_saved;
use anyhow::{Context, Result, ensure};
use aws_lc_rs::cipher::{
    AES_256, DecryptingKey, DecryptionContext, EncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use std::fs;
use std::path::Path;

const SECTOR: usize = 512;

struct XtsKeySize;
impl KeyType for XtsKeySize {
    fn len(&self) -> usize {
        64
    }
}

/// The file key: a protobuf with the version and 32 bytes, sealed like a saved password.
fn file_key(path: &Path) -> Result<[u8; 64]> {
    let metadata = decrypt_saved(&fs::read(path)?).context("Cannot open the key of the history")?;
    let key = metadata
        .strip_prefix(&[0x08, 1, 0x12, 32])
        .filter(|key| key.len() == 32)
        .context("The key of the history has another format")?;
    let mut derived = [0; 64];
    Salt::new(HKDF_SHA256, &[])
        .extract(key)
        .expand(&[b"stainless sqlite database pages"], XtsKeySize)
        .and_then(|key| key.fill(&mut derived))
        .ok()
        .context("Cannot derive the key of the pages")?;
    Ok(derived)
}

/// AES-256-XTS with the number of the sector as its tweak.
fn decrypt(data: &mut [u8], key: &[u8; 64]) -> Result<()> {
    let cipher = |key: &[u8]| UnboundCipherKey::new(&AES_256, key);
    let pages = DecryptingKey::ecb(cipher(&key[..32])?)?;
    let tweaks = EncryptingKey::ecb(cipher(&key[32..])?)?;
    for (number, sector) in data.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
        let mut first = (number as u128).to_le_bytes();
        tweaks.encrypt(&mut first)?;
        let mut tweak = u128::from_le_bytes(first);
        let mut mask = Vec::with_capacity(SECTOR);
        for _ in 0..SECTOR / 16 {
            mask.extend(tweak.to_le_bytes());
            tweak = (tweak << 1) ^ if tweak >> 127 == 1 { 0x87 } else { 0 };
        }
        let apply = |sector: &mut [u8]| {
            sector
                .iter_mut()
                .zip(&mask)
                .for_each(|(byte, mask)| *byte ^= mask);
        };
        apply(sector);
        pages.decrypt(sector, DecryptionContext::None)?;
        apply(sector);
    }
    Ok(())
}

/// What `query` finds in the history of the profile in `folder`.
pub(super) fn history_rows(folder: &Path, query: &str) -> Result<String> {
    for name in ["History", "Favicons", "Top Sites", "Shortcuts"] {
        ensure!(
            !folder.join(name).exists(),
            "The profile has a plain {name}"
        );
    }
    let mut data = fs::read(folder.join("Encrypted History"))?;
    ensure!(
        !data.is_empty() && data.len().is_multiple_of(SECTOR),
        "The encrypted history has {} bytes",
        data.len()
    );
    decrypt(&mut data, &file_key(&folder.join("Encrypted History-key"))?)?;
    ensure!(
        data.starts_with(b"SQLite format 3\0"),
        "The history is not what its key opens"
    );
    let file = tempfile::NamedTempFile::new()?;
    fs::write(file.path(), data)?;
    rows(file.path(), query)
}
