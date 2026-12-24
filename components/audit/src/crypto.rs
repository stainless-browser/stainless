//! Every key of one store comes from one secret. Only standard constructions are used:
//! AES-256-GCM, Ed25519, HMAC-SHA-256, HKDF-SHA-256 and HPKE (RFC 9180).

use anyhow::{Context, Result, anyhow, ensure};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::agreement::{PrivateKey, X25519};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use aws_lc_rs::{digest, hkdf, hmac, rand};
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_256 as HPKE;
use rustls::crypto::hpke::{EncapsulatedSecret, Hpke, HpkePrivateKey, HpkePublicKey};
use zeroize::Zeroizing;

const SECRET_BYTES: usize = 32;
const RECIPIENT_PREFIX: &str = "stainless-recipient-";
const WRAP_INFO: &[u8] = b"stainless-audit-bundle-key-v1";

/// The secret of one store. It lives in the Keychain and is never written elsewhere.
pub struct Secret(Zeroizing<[u8; SECRET_BYTES]>);

impl Secret {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0; SECRET_BYTES]);
        fill(bytes.as_mut_slice())?;
        Ok(Self(bytes))
    }

    pub(crate) fn from_hex(text: &str) -> Result<Self> {
        let bytes = Zeroizing::new(from_hex(text)?);
        let mut secret = Zeroizing::new([0; SECRET_BYTES]);
        ensure!(bytes.len() == SECRET_BYTES, "The audit key is damaged");
        secret.copy_from_slice(&bytes);
        Ok(Self(secret))
    }

    pub(crate) fn hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex(self.0.as_slice()))
    }

    fn derive(&self, purpose: &str) -> Result<Zeroizing<[u8; SECRET_BYTES]>> {
        let mut key = Zeroizing::new([0; SECRET_BYTES]);
        hkdf::Salt::new(hkdf::HKDF_SHA256, b"stainless-audit-v1")
            .extract(self.0.as_slice())
            .expand(&[purpose.as_bytes()], hkdf::HKDF_SHA256)
            .and_then(|okm| okm.fill(key.as_mut_slice()))
            .map_err(|_| anyhow!("Cannot derive an audit key"))?;
        Ok(key)
    }
}

pub struct Keys {
    storage: LessSafeKey,
    names: hmac::Key,
    signer: Ed25519KeyPair,
    receiving: Zeroizing<[u8; SECRET_BYTES]>,
}

impl Keys {
    pub fn new(secret: &Secret) -> Result<Self> {
        Ok(Self {
            storage: aead(secret.derive("storage")?.as_slice())?,
            names: hmac::Key::new(hmac::HMAC_SHA256, secret.derive("names")?.as_slice()),
            signer: Ed25519KeyPair::from_seed_unchecked(secret.derive("signing")?.as_slice())
                .map_err(|_| anyhow!("Cannot create the audit signing key"))?,
            receiving: secret.derive("receiving")?,
        })
    }

    pub fn seal(&self, context: &str, plain: &[u8]) -> Result<Vec<u8>> {
        seal(&self.storage, context.as_bytes(), plain)
    }

    pub fn open(&self, context: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        open(&self.storage, context.as_bytes(), sealed)
    }

    /// A file name that does not reveal the hash of the content.
    pub fn file_name(&self, content: &str) -> String {
        hex(hmac::sign(&self.names, content.as_bytes()).as_ref())
    }

    pub fn public_key(&self) -> String {
        hex(self.signer.public_key().as_ref())
    }

    pub fn sign(&self, domain: &str, text: &[u8]) -> String {
        hex(self
            .signer
            .sign(&[domain.as_bytes(), text].concat())
            .as_ref())
    }

    /// The address that others encrypt bundles to.
    pub fn recipient(&self) -> Result<Recipient> {
        let public = PrivateKey::from_private_key(&X25519, self.receiving.as_slice())
            .ok()
            .and_then(|key| key.compute_public_key().ok())
            .context("Cannot create the audit recipient key")?;
        Ok(Recipient(public.as_ref().to_vec()))
    }

    pub fn unwrap_key(&self, encapsulated: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        HPKE.open(
            &EncapsulatedSecret(encapsulated.to_vec()),
            WRAP_INFO,
            b"",
            wrapped,
            &HpkePrivateKey::from(self.receiving.to_vec()),
        )
        .map(Zeroizing::new)
        .context("This bundle's key was changed")
    }
}

pub fn verify(public_key: &str, domain: &str, text: &[u8], signature: &str) -> Result<()> {
    UnparsedPublicKey::new(&ED25519, from_hex(public_key)?)
        .verify(&[domain.as_bytes(), text].concat(), &from_hex(signature)?)
        .map_err(|_| anyhow!("The signature does not match"))
}

/// The public key of someone who may read an encrypted bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Recipient(Vec<u8>);

impl Recipient {
    pub fn parse(text: &str) -> Result<Self> {
        let key = text
            .trim()
            .strip_prefix(RECIPIENT_PREFIX)
            .and_then(|key| from_hex(key).ok())
            .filter(|key| key.len() == 32)
            .context("A recipient looks like stainless-recipient- and 64 hex digits")?;
        Ok(Self(key))
    }

    pub(crate) fn wrap_key(&self, key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let (encapsulated, wrapped) = HPKE
            .seal(WRAP_INFO, b"", key, &HpkePublicKey(self.0.clone()))
            .context("Cannot encrypt for this recipient")?;
        Ok((encapsulated.0, wrapped))
    }
}

impl std::fmt::Display for Recipient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{RECIPIENT_PREFIX}{}", hex(&self.0))
    }
}

/// Encrypts with a key that is used once.
pub fn seal_once(key: &[u8], context: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    seal(&aead(key)?, context, plain)
}

pub fn open_once(key: &[u8], context: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    open(&aead(key)?, context, sealed)
}

fn aead(key: &[u8]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| anyhow!("Invalid encryption key"))
}

/// Returns a random nonce and the encrypted text.
fn seal(key: &LessSafeKey, context: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    fill(&mut nonce)?;
    let mut text = plain.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(context),
        &mut text,
    )
    .map_err(|_| anyhow!("Cannot encrypt audit data"))?;
    Ok([nonce.as_slice(), &text].concat())
}

fn open(key: &LessSafeKey, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let (nonce, text) = sealed
        .split_first_chunk::<NONCE_LEN>()
        .context("Encrypted data is incomplete")?;
    let mut text = text.to_vec();
    let length = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(context),
            &mut text,
        )
        .map_err(|_| anyhow!("Encrypted data was changed, or belongs to another key"))?
        .len();
    text.truncate(length);
    Ok(text)
}

pub fn fill(bytes: &mut [u8]) -> Result<()> {
    rand::fill(bytes).map_err(|_| anyhow!("The Mac provided no random numbers"))
}

pub fn sha256(parts: &[&[u8]]) -> String {
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part);
    }
    hex(context.finish().as_ref())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn from_hex(text: &str) -> Result<Vec<u8>> {
    ensure!(
        text.len().is_multiple_of(2) && text.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Expected hex digits"
    );
    (0..text.len())
        .step_by(2)
        .map(|index| Ok(u8::from_str_radix(&text[index..index + 2], 16)?))
        .collect()
}
