use crate::base32;
use crate::crypto::{self, Key, Point, TAG_LEN, hpke, random};
use crate::{Error, Group, Id, Result};
use aws_lc_rs::agreement::{self, ECDH_P256, ParsedPublicKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, UnparsedPublicKey,
};
use minicbor::{Decode, Encode};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(crate) const SIGNATURE_LEN: usize = 64;

const MEMBER_LABEL: &[u8] = b"Stainless sync member 1";
const DEVICE_SIGN_LABEL: &[u8] = b"Stainless sync device sign 1";
const DEVICE_AGREE_LABEL: &[u8] = b"Stainless sync device agree 1";
const RECOVERY_SIGN_LABEL: &[u8] = b"Stainless sync recovery sign 1";
const RECOVERY_AGREE_LABEL: &[u8] = b"Stainless sync recovery agree 1";
const WRAP_LABEL: &[u8] = b"Stainless sync group key 1";
const PREVIOUS_LABEL: &[u8] = b"Stainless sync previous key 1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum Role {
    #[n(1)]
    Device,
    /// The recovery key. It can only add a device.
    #[n(2)]
    Recovery,
}

/// The public keys of a member, as uncompressed P-256 points.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Member {
    #[n(0)]
    pub role: Role,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub(crate) sign: Point,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub(crate) agree: Point,
}

impl Member {
    pub fn id(&self) -> Id {
        let hash = crypto::sha256(&[MEMBER_LABEL, &self.sign, &self.agree]);
        let mut id = Id::default();
        id.copy_from_slice(&hash[..16]);
        id
    }

    pub(crate) fn validate(&self) -> Result<()> {
        for point in [&self.sign, &self.agree] {
            ParsedPublicKey::try_from(agreement::UnparsedPublicKey::new(&ECDH_P256, point))
                .map_err(|_| Error::NotAllowed)?;
        }
        if self.sign == self.agree {
            return Err(Error::NotAllowed);
        }
        Ok(())
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.sign)
            .verify(message, signature)
            .map_err(|_| Error::BadSignature)
    }

    /// The group key for this member.
    pub(crate) fn wrap(&self, group: &Id, epoch: u64, key: &Key) -> Result<Vec<u8>> {
        let aad = wrap_aad(group, epoch, &self.id());
        hpke::seal(&self.agree, WRAP_LABEL, &aad, key.as_slice())
    }
}

fn wrap_aad(group: &Id, epoch: u64, member: &Id) -> Vec<u8> {
    [group.as_slice(), &epoch.to_be_bytes(), member].concat()
}

/// 256 random bits that the user writes down. They bring back the group without any device.
pub struct RecoveryKey(Zeroizing<[u8; 32]>);

const RECOVERY_TEXT_LABEL: &[u8] = b"Stainless sync recovery key 1";
const RECOVERY_CHECKSUM_LEN: usize = 3;

impl RecoveryKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(random()?)))
    }

    fn with_checksum(&self) -> Zeroizing<[u8; 32 + RECOVERY_CHECKSUM_LEN]> {
        let mut data = Zeroizing::new([0; 32 + RECOVERY_CHECKSUM_LEN]);
        let checksum = crypto::sha256(&[RECOVERY_TEXT_LABEL, self.0.as_slice()]);
        data[..32].copy_from_slice(self.0.as_slice());
        data[32..].copy_from_slice(&checksum[..RECOVERY_CHECKSUM_LEN]);
        data
    }

    /// 14 groups of 4 letters and digits. The last 24 bits are a checksum.
    pub fn to_text(&self) -> Zeroizing<String> {
        base32::encode(self.with_checksum().as_slice())
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let data: Zeroizing<[u8; 32 + RECOVERY_CHECKSUM_LEN]> =
            base32::decode(text).ok_or(Error::Damaged)?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&data[..32]);
        let key = Self(key);
        if *key.with_checksum() != *data {
            return Err(Error::Damaged);
        }
        Ok(key)
    }

    pub fn keys(&self) -> Result<SecretKeys> {
        SecretKeys::from_recovery_key(&self.0)
    }
}

/// The private keys of a member. In the browser those of a device stay in the Secure Enclave
/// instead.
pub struct SecretKeys {
    member: Member,
    sign: EcdsaKeyPair,
    agree: Key,
}

impl SecretKeys {
    /// The keys of a device that keeps 32 random bytes, because it has no Secure Enclave.
    pub fn from_device_secret(secret: &[u8; 32]) -> Result<Self> {
        Self::derive(
            Role::Device,
            &crypto::hkdf(secret, b"", &[DEVICE_SIGN_LABEL]),
            &crypto::hkdf(secret, b"", &[DEVICE_AGREE_LABEL]),
        )
    }

    pub(crate) fn from_recovery_key(key: &[u8; 32]) -> Result<Self> {
        Self::derive(
            Role::Recovery,
            &crypto::hkdf(key, b"", &[RECOVERY_SIGN_LABEL]),
            &crypto::hkdf(key, b"", &[RECOVERY_AGREE_LABEL]),
        )
    }

    pub(crate) fn derive(role: Role, sign: &Key, agree: &Key) -> Result<Self> {
        let sign = hpke::derive_private_key(sign.as_slice())?;
        let agree = hpke::derive_private_key(agree.as_slice())?;
        let sign_public = hpke::public_key(&sign)?;
        Ok(Self {
            member: Member {
                role,
                sign: sign_public,
                agree: hpke::public_key(&agree)?,
            },
            sign: EcdsaKeyPair::from_private_key_and_public_key(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                sign.as_slice(),
                &sign_public,
            )
            .map_err(|_| Error::Crypto)?,
            agree,
        })
    }

    pub fn member(&self) -> &Member {
        &self.member
    }

    pub fn id(&self) -> Id {
        self.member.id()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        let signature = self
            .sign
            .sign(&SystemRandom::new(), message)
            .map_err(|_| Error::Crypto)?;
        signature.as_ref().try_into().map_err(|_| Error::Crypto)
    }

    fn unwrap(&self, group: &Id, epoch: u64, wrapped: &[u8]) -> Result<Key> {
        let aad = wrap_aad(group, epoch, &self.id());
        to_key(&hpke::open(&self.agree, WRAP_LABEL, &aad, wrapped)?)
    }
}

fn to_key(bytes: &[u8]) -> Result<Key> {
    let mut key = Key::default();
    if bytes.len() != key.len() {
        return Err(Error::Damaged);
    }
    key.copy_from_slice(bytes);
    Ok(key)
}

fn previous_cipher(group: &Id, epoch: u64, key: &Key) -> (Key, Vec<u8>) {
    let aad = [group.as_slice(), &epoch.to_be_bytes()].concat();
    (crypto::hkdf(key.as_slice(), group, &[PREVIOUS_LABEL]), aad)
}

/// The key of the epoch before, for those who have the key of `epoch`.
pub(crate) fn wrap_previous(group: &Id, epoch: u64, key: &Key, previous: &Key) -> Result<Vec<u8>> {
    let (key, aad) = previous_cipher(group, epoch, key);
    // Room for the tag, so that no copy of the key is left behind.
    let mut data = Vec::with_capacity(previous.len() + TAG_LEN);
    data.extend_from_slice(previous.as_slice());
    crypto::encrypt(&key, &aad, data)
}

/// The group keys that a member can read, by epoch.
pub struct GroupKeys(BTreeMap<u64, Key>);

impl GroupKeys {
    /// The last key that `member` got and all before it.
    pub fn unlock(group: &Group, member: &SecretKeys) -> Result<Self> {
        let id = member.id();
        let (mut number, mut epoch) = group
            .epochs()
            .rev()
            .find(|(_, epoch)| epoch.wrapped.contains_key(&id))
            .ok_or(Error::NoKey)?;
        let mut key = member.unwrap(group.id(), number, &epoch.wrapped[&id])?;
        let mut keys = BTreeMap::new();
        while number > 1 {
            let (cipher, aad) = previous_cipher(group.id(), number, &key);
            let previous = to_key(&crypto::decrypt(&cipher, &aad, &epoch.previous_key)?)?;
            keys.insert(number, std::mem::replace(&mut key, previous));
            number -= 1;
            epoch = group.epoch_record(number).ok_or(Error::NoKey)?;
        }
        keys.insert(number, key);
        Ok(Self(keys))
    }

    pub(crate) fn get(&self, epoch: u64) -> Result<&Key> {
        self.0.get(&epoch).ok_or(Error::NoKey)
    }
}
