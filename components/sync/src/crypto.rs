//! Standard constructions on top of AWS-LC, and the strict reading of CBOR.

use crate::{Error, Hash, Result};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::agreement::{ECDH_P256, PrivateKey};
use aws_lc_rs::{digest, hmac, rand};
use minicbor::{Decode, Encode};
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256 as HPKE;
use rustls::crypto::hpke::{EncapsulatedSecret, Hpke, HpkePrivateKey, HpkePublicKey};
use zeroize::Zeroizing;

pub(crate) const POINT_LEN: usize = 65;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) type Point = [u8; POINT_LEN];
pub(crate) type Key = Zeroizing<[u8; 32]>;

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    rand::fill(&mut bytes).map_err(|_| Error::Crypto)?;
    Ok(bytes)
}

pub(crate) fn sha256(parts: &[&[u8]]) -> Hash {
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part);
    }
    let mut hash = Hash::default();
    hash.copy_from_slice(context.finish().as_ref());
    hash
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    for part in parts {
        context.update(part);
    }
    let mut tag = Key::default();
    tag.copy_from_slice(context.sign().as_ref());
    tag
}

/// HKDF-Extract of RFC 5869.
fn extract(salt: &[u8], secret: &[&[u8]]) -> Key {
    hmac_sha256(salt, secret)
}

/// The first block of HKDF-Expand, which is all that keys and nonces need.
fn expand(key: &Key, info: &[&[u8]]) -> Key {
    let mut parts = info.to_vec();
    parts.push(&[1]);
    hmac_sha256(key.as_slice(), &parts)
}

/// HKDF-SHA-256 with 32 bytes of output.
pub(crate) fn hkdf(secret: &[u8], salt: &[u8], info: &[&[u8]]) -> Key {
    expand(&extract(salt, &[secret]), info)
}

fn aes(key: &Key) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, key.as_slice())
        .map(LessSafeKey::new)
        .map_err(|_| Error::Crypto)
}

/// AES-256-GCM. Every key here encrypts one message, so the nonce can stay zero.
pub(crate) fn encrypt(key: &Key, aad: &[u8], mut data: Vec<u8>) -> Result<Vec<u8>> {
    let nonce = Nonce::assume_unique_for_key([0; NONCE_LEN]);
    aes(key)?
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut data)
        .map_err(|_| Error::Crypto)?;
    Ok(data)
}

pub(crate) fn decrypt(key: &Key, aad: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(data.to_vec());
    let nonce = Nonce::assume_unique_for_key([0; NONCE_LEN]);
    let length = aes(key)?
        .open_in_place(nonce, Aad::from(aad), &mut data)
        .map_err(|_| Error::Damaged)?
        .len();
    data.truncate(length);
    Ok(data)
}

/// HPKE of RFC 9180 in base mode, for one message. The Secure Enclave supports this suite.
pub(crate) mod hpke {
    use super::*;

    const KEM: &[u8] = b"HPKE-v1KEM\x00\x10";

    /// DeriveKeyPair, for a key pair that comes from a secret.
    pub(crate) fn derive_private_key(secret: &[u8]) -> Result<Key> {
        let prk = extract(b"", &[KEM, b"dkp_prk", secret]);
        for counter in 0..=u8::MAX {
            let candidate = expand(&prk, &[&[0, 32], KEM, b"candidate", &[counter]]);
            // Refuses zero and what is not below the order of the curve.
            if public_key(&candidate).is_ok() {
                return Ok(candidate);
            }
        }
        Err(Error::Crypto)
    }

    pub(crate) fn public_key(key: &Key) -> Result<Point> {
        let public = PrivateKey::from_private_key(&ECDH_P256, key.as_slice())
            .and_then(|key| Ok(key.compute_public_key()?))
            .map_err(|_| Error::Crypto)?;
        public.as_ref().try_into().map_err(|_| Error::Crypto)
    }

    /// The one-time public key, followed by the ciphertext.
    pub(crate) fn seal(to: &Point, info: &[u8], aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let (enc, sealed) = HPKE
            .seal(info, aad, data, &HpkePublicKey(to.to_vec()))
            .map_err(|_| Error::Crypto)?;
        Ok([enc.0, sealed].concat())
    }

    pub(crate) fn open(
        key: &Key,
        info: &[u8],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (enc, sealed) = sealed.split_at_checked(POINT_LEN).ok_or(Error::Damaged)?;
        HPKE.open(
            &EncapsulatedSecret(enc.to_vec()),
            info,
            aad,
            sealed,
            &HpkePrivateKey::from(key.to_vec()),
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Damaged)
    }
}

pub(crate) fn encode<T: Encode<()>>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    minicbor::encode(value, &mut bytes).expect("Writing to memory cannot fail");
    bytes
}

/// Accepts exactly what `encode()` writes, so that a value has only one form.
pub(crate) fn decode<T: for<'a> Decode<'a, ()> + Encode<()>>(bytes: &[u8]) -> Result<T> {
    let value = minicbor::decode(bytes).map_err(|_| Error::Damaged)?;
    if encode(&value) != bytes {
        return Err(Error::Damaged);
    }
    Ok(value)
}

/// Every signed or encrypted content starts with the version, so that a newer one can be told
/// from damage.
pub(crate) fn decode_versioned<T: for<'a> Decode<'a, ()> + Encode<()>>(bytes: &[u8]) -> Result<T> {
    let mut decoder = minicbor::Decoder::new(bytes);
    decoder.array().map_err(|_| Error::Damaged)?;
    if decoder.u64().map_err(|_| Error::Damaged)? > crate::VERSION {
        return Err(Error::NewerVersion);
    }
    decode(bytes)
}
