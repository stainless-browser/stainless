//! How a new device and one of the group find and trust each other with a one-time code. The server
//! passes on two messages that it can neither read nor change.

use crate::crypto::{self, Key, TAG_LEN};
use crate::{Error, Group, Hash, Id, Member, Result, Role, SecretKeys, VERSION};
use minicbor::{Decode, Encode};
use zeroize::Zeroizing;

/// The most bytes of a message.
pub const MAX_PAIRING: usize = 1024;
/// The most bytes of the name of a device.
pub const MAX_DEVICE_NAME: usize = 100;

const MAILBOX_LABEL: &[u8] = b"Stainless sync mailbox 1";
const REQUEST_LABEL: &[u8] = b"Stainless sync join request 1";
const ANSWER_LABEL: &[u8] = b"Stainless sync join answer 1";
/// Crockford's Base32, as for recovery keys.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LEN: usize = 16;

/// 128 random bits, which a paired device shows and the new one gets from the user.
pub struct PairingCode(Zeroizing<[u8; CODE_LEN]>);

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
struct Message {
    #[cbor(n(0), with = "minicbor::bytes")]
    salt: [u8; 32],
    #[cbor(n(1), with = "minicbor::bytes")]
    ciphertext: Vec<u8>,
}

/// What the new device sends.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct JoinRequest {
    #[n(0)]
    version: u64,
    #[n(1)]
    pub member: Member,
    /// To show it to the user, who decides.
    #[n(2)]
    pub name: String,
}

/// What it gets back: which list of members is the right one.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct JoinAnswer {
    #[n(0)]
    version: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    group: Id,
    #[n(2)]
    entry: u64,
    #[cbor(n(3), with = "minicbor::bytes")]
    entry_hash: Hash,
}

impl JoinRequest {
    pub fn new(keys: &SecretKeys, name: &str) -> Result<Self> {
        let request = Self {
            version: VERSION,
            member: keys.member().clone(),
            name: name.trim().to_owned(),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<()> {
        self.member.validate()?;
        let name = &self.name;
        if self.member.role != Role::Device
            || name.is_empty()
            || name.len() > MAX_DEVICE_NAME
            || name.chars().any(char::is_control)
        {
            return Err(Error::NotAllowed);
        }
        Ok(())
    }
}

impl JoinAnswer {
    /// For a list that has the new device already.
    pub fn new(group: &Group) -> Self {
        let (entry, entry_hash) = group.head();
        Self {
            version: VERSION,
            group: *group.id(),
            entry,
            entry_hash,
        }
    }

    /// Whether the list from the server is the one of the paired device, with the new one in it.
    pub fn check(&self, group: &Group, member: &Id) -> Result<()> {
        if self.group != *group.id() {
            return Err(Error::OtherGroup);
        }
        if group.head().0 < self.entry {
            return Err(Error::MissingEntries);
        }
        if !group.contains(self.entry, &self.entry_hash) {
            return Err(Error::Forked);
        }
        if !group.is_member(member) {
            return Err(Error::NotAMember);
        }
        Ok(())
    }
}

impl PairingCode {
    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(crypto::random()?)))
    }

    /// 26 letters and digits in groups of 4, without I, L, O and U.
    pub fn to_text(&self) -> Zeroizing<String> {
        // Two more zero bits fill the last character.
        let bits = u128::from_be_bytes(*self.0);
        let mut text = Zeroizing::new(String::with_capacity(32));
        for index in 0..26 {
            if index > 0 && index % 4 == 0 {
                text.push('-');
            }
            let value = match index {
                25 => bits << 2,
                _ => bits >> (123 - 5 * index),
            };
            text.push(char::from(ALPHABET[(value & 31) as usize]));
        }
        text
    }

    /// Accepts lower case, spaces, dashes, and letters that look like digits.
    pub fn from_text(text: &str) -> Result<Self> {
        let mut bits = 0_u128;
        let mut count = 0;
        for character in text.chars() {
            if character == '-' || character.is_ascii_whitespace() {
                continue;
            }
            let character = match character.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let value = ALPHABET
                .iter()
                .position(|&known| char::from(known) == character)
                .ok_or(Error::Damaged)? as u128;
            count += 1;
            bits = match count {
                ..=25 => bits << 5 | value,
                26 if value & 3 == 0 => bits << 3 | value >> 2,
                _ => return Err(Error::Damaged),
            };
        }
        if count != 26 {
            return Err(Error::Damaged);
        }
        Ok(Self(Zeroizing::new(bits.to_be_bytes())))
    }

    /// Where the server keeps the messages. It says nothing about the code.
    pub fn mailbox(&self) -> Id {
        let hash = crypto::hkdf(self.0.as_slice(), b"", &[MAILBOX_LABEL]);
        let mut id = Id::default();
        id.copy_from_slice(&hash[..16]);
        id
    }

    fn key(&self, label: &[u8], salt: &[u8; 32]) -> Key {
        crypto::hkdf(self.0.as_slice(), salt, &[label])
    }

    fn seal<T: Encode<()>>(&self, label: &[u8], content: &T) -> Result<Vec<u8>> {
        let salt = crypto::random()?;
        let mut data = crypto::encode(content);
        data.reserve_exact(TAG_LEN);
        let ciphertext = crypto::encrypt(&self.key(label, &salt), b"", data)?;
        Ok(crypto::encode(&Message { salt, ciphertext }))
    }

    fn open<T: for<'a> Decode<'a, ()> + Encode<()>>(
        &self,
        label: &[u8],
        message: &[u8],
    ) -> Result<T> {
        if message.len() > MAX_PAIRING {
            return Err(Error::TooLarge);
        }
        let message: Message = crypto::decode(message)?;
        let key = self.key(label, &message.salt);
        crypto::decode_versioned(&crypto::decrypt(&key, b"", &message.ciphertext)?)
    }

    pub fn seal_request(&self, request: &JoinRequest) -> Result<Vec<u8>> {
        self.seal(REQUEST_LABEL, request)
    }

    pub fn open_request(&self, message: &[u8]) -> Result<JoinRequest> {
        let request: JoinRequest = self.open(REQUEST_LABEL, message)?;
        request.validate()?;
        Ok(request)
    }

    pub fn seal_answer(&self, answer: &JoinAnswer) -> Result<Vec<u8>> {
        self.seal(ANSWER_LABEL, answer)
    }

    pub fn open_answer(&self, message: &[u8]) -> Result<JoinAnswer> {
        self.open(ANSWER_LABEL, message)
    }
}
