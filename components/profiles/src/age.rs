//! The part of the age file format (<https://c2sp.org/age>) that a passphrase needs, so that
//! other programs can open a backup too. The vault's exports use the same format.

use anyhow::{Context, Result, anyhow, ensure};
use aws_lc_rs::aead::{
    Aad, CHACHA20_POLY1305, LessSafeKey, MAX_TAG_LEN, NONCE_LEN, Nonce, UnboundKey,
};
use aws_lc_rs::{hkdf, hmac, rand};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use std::io::{self, BufRead, Read, Write};
use zeroize::Zeroizing;

const VERSION: &str = "age-encryption.org/v1";
const SALT_LABEL: &[u8] = b"age-encryption.org/v1/scrypt";
const SALT_LEN: usize = 16;
const FILE_KEY_LEN: usize = 16;
const PAYLOAD_NONCE_LEN: usize = 16;
const CHUNK: usize = 64 * 1024;
const MAX_HEADER_LINE: u64 = 256;
/// N = 2^18 with r = 8 needs 256 MiB, as for the vault's exports.
pub(crate) const WORK_FACTOR: u8 = 18;
const MAX_WORK_FACTOR: u8 = 20;

type Key = Zeroizing<[u8; 32]>;

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    rand::fill(&mut bytes).map_err(|_| anyhow!("No random numbers are available"))?;
    Ok(bytes)
}

fn passphrase_key(passphrase: &str, salt: &[u8; SALT_LEN], work_factor: u8) -> Result<Key> {
    let salt = [SALT_LABEL, salt].concat();
    let cost = 1_u64 << work_factor;
    let mut key = Zeroizing::new([0; 32]);
    // SAFETY: every pointer comes from a slice and is passed with that slice's length.
    let result = unsafe {
        aws_lc_sys::EVP_PBE_scrypt(
            passphrase.as_ptr().cast(),
            passphrase.len(),
            salt.as_ptr(),
            salt.len(),
            cost,
            8,
            1,
            // N blocks of 128 * r bytes, and some more for its own state.
            (cost as usize + 64) * 1024,
            key.as_mut_ptr(),
            key.len(),
        )
    };
    ensure!(result == 1, "There is not enough memory for the passphrase");
    Ok(key)
}

fn derive(file_key: &[u8], salt: &[u8], purpose: &[u8]) -> Result<Key> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(file_key)
        .expand(&[purpose], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(key.as_mut_slice()))
        .map_err(|_| anyhow!("Cannot derive a backup key"))?;
    Ok(key)
}

fn cipher(key: &Key) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key.as_slice())
            .map_err(|_| anyhow!("Cannot use a backup key"))?,
    ))
}

fn header_mac(file_key: &[u8], header: &str) -> Result<(hmac::Key, hmac::Tag)> {
    let key = hmac::Key::new(
        hmac::HMAC_SHA256,
        derive(file_key, &[], b"header")?.as_slice(),
    );
    let tag = hmac::sign(&key, header.as_bytes());
    Ok((key, tag))
}

/// Counts the chunks and marks the last one, so that none can be moved or left out.
#[derive(Default)]
struct Counter(u64);

impl Counter {
    fn next(&mut self, last: bool) -> Nonce {
        let mut nonce = [0; NONCE_LEN];
        nonce[3..11].copy_from_slice(&self.0.to_be_bytes());
        nonce[11] = last.into();
        self.0 += 1;
        Nonce::assume_unique_for_key(nonce)
    }
}

/// Encrypts what is written to it. Without `finish()` the file is not complete, and `Reader`
/// refuses it.
pub(crate) struct Writer<W: Write> {
    output: W,
    cipher: LessSafeKey,
    counter: Counter,
    chunk: Zeroizing<Vec<u8>>,
}

impl<W: Write> Writer<W> {
    pub(crate) fn new(mut output: W, passphrase: &str, work_factor: u8) -> Result<Self> {
        let salt = random::<SALT_LEN>()?;
        let file_key = Zeroizing::new(random::<FILE_KEY_LEN>()?);
        let mut wrapped = file_key.to_vec();
        cipher(&passphrase_key(passphrase, &salt, work_factor)?)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key([0; NONCE_LEN]),
                Aad::empty(),
                &mut wrapped,
            )
            .map_err(|_| anyhow!("Cannot encrypt the backup key"))?;
        let header = format!(
            "{VERSION}\n-> scrypt {} {work_factor}\n{}\n---",
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(wrapped)
        );
        let (_, mac) = header_mac(file_key.as_slice(), &header)?;
        let nonce = random::<PAYLOAD_NONCE_LEN>()?;
        writeln!(output, "{header} {}", STANDARD_NO_PAD.encode(mac))?;
        output.write_all(&nonce)?;
        Ok(Self {
            output,
            cipher: cipher(&derive(file_key.as_slice(), &nonce, b"payload")?)?,
            counter: Counter::default(),
            chunk: Zeroizing::new(Vec::with_capacity(CHUNK + MAX_TAG_LEN)),
        })
    }

    fn write_chunk(&mut self, last: bool) -> io::Result<()> {
        self.cipher
            .seal_in_place_append_tag(self.counter.next(last), Aad::empty(), &mut *self.chunk)
            .map_err(|_| io::Error::other("Cannot encrypt the backup"))?;
        self.output.write_all(&self.chunk)?;
        self.chunk.clear();
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<W> {
        self.write_chunk(true)?;
        self.output.flush()?;
        Ok(self.output)
    }
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // A full chunk waits, because it may be the last one.
        if self.chunk.len() == CHUNK {
            self.write_chunk(false)?;
        }
        let count = bytes.len().min(CHUNK - self.chunk.len());
        self.chunk.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    /// Only whole chunks can be written, so this does not write what is still waiting.
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

/// Decrypts a file. It gives only bytes that were checked, but a missing end shows only when
/// everything was read.
pub(crate) struct Reader<R: BufRead> {
    input: R,
    cipher: LessSafeKey,
    counter: Counter,
    chunk: Zeroizing<Vec<u8>>,
    position: usize,
    last: bool,
}

fn header_line(input: &mut impl BufRead) -> Result<String> {
    let mut line = String::new();
    input
        .take(MAX_HEADER_LINE)
        .read_line(&mut line)
        .map_err(|_| anyhow!("This is not an encrypted Stainless backup"))?;
    ensure!(
        line.pop() == Some('\n'),
        "This is not an encrypted Stainless backup"
    );
    Ok(line)
}

fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    STANDARD_NO_PAD
        .decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .context("The header of the encrypted backup is damaged")
}

impl<R: BufRead> Reader<R> {
    pub(crate) fn new(mut input: R, passphrase: &str) -> Result<Self> {
        const DAMAGED: &str = "The header of the encrypted backup is damaged";
        ensure!(
            header_line(&mut input)? == VERSION,
            "This is not an encrypted Stainless backup"
        );
        let recipient = header_line(&mut input)?;
        let (salt, work) = recipient
            .strip_prefix("-> scrypt ")
            .and_then(|arguments| arguments.split_once(' '))
            .context("This file does not open with a passphrase")?;
        let work_factor: u8 = work.parse().context(DAMAGED)?;
        ensure!(work_factor.to_string() == work && work_factor > 0, DAMAGED);
        ensure!(
            work_factor <= MAX_WORK_FACTOR,
            "This file asks for too much memory and was refused"
        );
        let wrapped = header_line(&mut input)?;
        let mac_line = header_line(&mut input)?;
        let mac = decode::<32>(mac_line.strip_prefix("--- ").context(DAMAGED)?)?;

        let mut file_key = Zeroizing::new(decode::<{ FILE_KEY_LEN + 16 }>(&wrapped)?);
        cipher(&passphrase_key(passphrase, &decode(salt)?, work_factor)?)?
            .open_in_place(
                Nonce::assume_unique_for_key([0; NONCE_LEN]),
                Aad::empty(),
                file_key.as_mut_slice(),
            )
            .map_err(|_| anyhow!("Wrong passphrase, or the file is damaged"))?;
        let file_key = &file_key[..FILE_KEY_LEN];
        let (key, _) = header_mac(file_key, "")?;
        hmac::verify(
            &key,
            format!("{VERSION}\n{recipient}\n{wrapped}\n---").as_bytes(),
            &mac,
        )
        .map_err(|_| anyhow!(DAMAGED))?;
        let mut nonce = [0; PAYLOAD_NONCE_LEN];
        input.read_exact(&mut nonce).context(DAMAGED)?;
        Ok(Self {
            input,
            cipher: cipher(&derive(file_key, &nonce, b"payload")?)?,
            counter: Counter::default(),
            chunk: Zeroizing::new(Vec::with_capacity(CHUNK + MAX_TAG_LEN)),
            position: 0,
            last: false,
        })
    }

    fn read_chunk(&mut self) -> io::Result<()> {
        let damaged = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "The encrypted backup is damaged or not complete",
            )
        };
        let first = self.counter.0 == 0;
        self.position = 0;
        self.chunk.clear();
        self.input
            .by_ref()
            .take((CHUNK + MAX_TAG_LEN) as u64)
            .read_to_end(&mut self.chunk)?;
        self.last = self.input.fill_buf()?.is_empty();
        let length = self
            .cipher
            .open_in_place(self.counter.next(self.last), Aad::empty(), &mut self.chunk)
            .map_err(|_| damaged())?
            .len();
        self.chunk.truncate(length);
        // Only a file without content ends with an empty chunk.
        if length == 0 && !first {
            return Err(damaged());
        }
        Ok(())
    }
}

impl<R: BufRead> Read for Reader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.position == self.chunk.len() && !self.last {
            self.read_chunk()?;
        }
        let count = output.len().min(self.chunk.len() - self.position);
        output[..count].copy_from_slice(&self.chunk[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &str = "synthetic passphrase";
    // From the vault's tests, made with a separate program that also opens the test files of
    // the age project.
    const FROM_ANOTHER_PROGRAM: &str = concat!(
        "6167652d656e6372797074696f6e2e6f72672f76310a2d3e207363727970742045424553",
        "457851564668635947526f624842306548772031300a642b4b794574533455347a446444",
        "344f6b50703567316a4e34744b354c36596e58334877355a41794c54730a2d2d2d204a36",
        "2b334f6c316b52764149586955354a4e744a394c625254674e68554b64375262526a7134",
        "30783231670a202122232425262728292a2b2c2d2e2f21faad50430e11dc2c25603423a1",
        "9ec4f524de4c0b535b813f0fcf02f3384433",
    );

    fn encrypt(data: &[u8]) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), PASSPHRASE, 4).unwrap();
        writer.write_all(data).unwrap();
        writer.finish().unwrap()
    }

    fn decrypt(file: &[u8], passphrase: &str) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        Reader::new(file, passphrase)?.read_to_end(&mut data)?;
        Ok(data)
    }

    #[test]
    fn opens_a_file_of_another_program() {
        let file: Vec<u8> = (0..FROM_ANOTHER_PROGRAM.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&FROM_ANOTHER_PROGRAM[index..index + 2], 16).unwrap())
            .collect();
        assert_eq!(decrypt(&file, PASSPHRASE).unwrap(), b"synthetic export");
    }

    #[test]
    fn reads_back_every_length_around_a_chunk() {
        for length in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 200_000] {
            let data: Vec<u8> = (0..length).map(|index| index as u8).collect();
            assert_eq!(decrypt(&encrypt(&data), PASSPHRASE).unwrap(), data);
        }
        assert_ne!(encrypt(b"same"), encrypt(b"same"));
    }

    #[test]
    fn refuses_changed_and_cut_files_and_other_passphrases() {
        let file = encrypt(b"data");
        assert!(decrypt(&file, "another passphrase").is_err());
        for index in 0..file.len() {
            let mut changed = file.clone();
            changed[index] ^= 1;
            assert!(decrypt(&changed, PASSPHRASE).is_err(), "byte {index}");
            assert!(decrypt(&file[..index], PASSPHRASE).is_err());
        }
        let large = encrypt(&vec![7; CHUNK + 1]);
        // Without the last chunk, and with something after it.
        assert!(decrypt(&large[..large.len() - 17], PASSPHRASE).is_err());
        assert!(decrypt(&[large.as_slice(), &[0]].concat(), PASSPHRASE).is_err());
        let mut unfinished = Writer::new(Vec::new(), PASSPHRASE, 4).unwrap();
        unfinished.write_all(&vec![7; CHUNK + 1]).unwrap();
        assert!(decrypt(&unfinished.output, PASSPHRASE).is_err());
    }

    #[test]
    fn refuses_a_file_that_asks_for_too_much_memory() {
        let text = format!(
            "{VERSION}\n-> scrypt {} 21\n{}\n--- {}\n",
            STANDARD_NO_PAD.encode([0; 16]),
            STANDARD_NO_PAD.encode([0; 32]),
            STANDARD_NO_PAD.encode([0; 32])
        );
        let error = decrypt(text.as_bytes(), PASSPHRASE).unwrap_err();
        assert!(error.to_string().contains("too much memory"));
    }
}
