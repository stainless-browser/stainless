//! What devices and the server send each other over HTTPS.

use crate::crypto::{self, encode};
use crate::keys::SIGNATURE_LEN;
use crate::{Error, Group, Id, Result, SecretKeys};
use minicbor::bytes::ByteVec;
use minicbor::{Decode, Encode};

const REQUEST_LABEL: &[u8] = b"Stainless sync request 1";
const SCHEME: &str = "Stainless-Sync ";
const MAX_CLOCK_DIFFERENCE: u64 = 5 * 60;

/// What a member signs for each request, so that it works only once, here and now.
pub struct Request<'a> {
    /// The address of the server as the user typed it: scheme, host and port, without a slash at
    /// the end.
    pub server: &'a str,
    pub method: &'a str,
    /// With the query.
    pub path: &'a str,
    pub body: &'a [u8],
}

impl Request<'_> {
    fn message(&self, unix_seconds: u64) -> Vec<u8> {
        let text = |text: &str| ByteVec::from(text.as_bytes().to_vec());
        let content = encode(&(
            text(self.server),
            text(self.method),
            text(self.path),
            unix_seconds,
            ByteVec::from(crypto::sha256(&[self.body]).to_vec()),
        ));
        [REQUEST_LABEL, &content].concat()
    }
}

/// The value of the `Authorization` header.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Authorization {
    #[cbor(n(0), with = "minicbor::bytes")]
    member: Id,
    #[n(1)]
    unix_seconds: u64,
    #[cbor(n(2), with = "minicbor::bytes")]
    signature: [u8; SIGNATURE_LEN],
}

impl Authorization {
    pub fn new(keys: &SecretKeys, request: &Request, unix_seconds: u64) -> Result<Self> {
        Ok(Self {
            member: keys.id(),
            unix_seconds,
            signature: keys.sign(&request.message(unix_seconds))?,
        })
    }

    pub fn from_header(value: &str) -> Result<Self> {
        let digits = value.strip_prefix(SCHEME).ok_or(Error::Damaged)?;
        crypto::decode(&from_hex(digits).ok_or(Error::Damaged)?)
    }

    pub fn to_header(&self) -> String {
        format!("{SCHEME}{}", to_hex(&encode(self)))
    }

    pub fn member(&self) -> &Id {
        &self.member
    }

    /// Only a current member can ask for something.
    pub fn check(&self, group: &Group, request: &Request, now: u64) -> Result<()> {
        self.check_by(group.member(&self.member), request, now)
    }

    /// Also a member that was removed. It may only ask for the entries up to that one, which tell
    /// it so.
    pub fn check_even_removed(&self, group: &Group, request: &Request, now: u64) -> Result<()> {
        self.check_by(group.member_ever(&self.member), request, now)
    }

    fn check_by(&self, member: Option<&crate::Member>, request: &Request, now: u64) -> Result<()> {
        member
            .ok_or(Error::NotAMember)?
            .verify(&request.message(self.unix_seconds), &self.signature)?;
        if self.unix_seconds.abs_diff(now) > MAX_CLOCK_DIFFERENCE {
            return Err(Error::WrongTime);
        }
        Ok(())
    }
}

/// A batch and where it is on the server.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct StoredBatch {
    #[n(0)]
    pub position: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub sealed: Vec<u8>,
}

/// The answer to a request for batches.
#[derive(Debug, Default, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Page {
    /// Snapshots that replaced batches after the position asked for. They come first.
    #[n(0)]
    pub snapshots: Vec<u64>,
    #[n(1)]
    pub batches: Vec<StoredBatch>,
    /// 1 if there are more batches, otherwise 0.
    #[n(2)]
    pub more: u64,
    /// Where to go on after applying all of this. It can be higher than that of the last batch,
    /// because snapshots replace batches.
    #[n(3)]
    pub position: u64,
}

impl Page {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        crypto::decode(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self)
    }
}

/// Several entries of the list of members in one answer.
pub fn encode_list(items: Vec<Vec<u8>>) -> Vec<u8> {
    encode(&items.into_iter().map(ByteVec::from).collect::<Vec<_>>())
}

pub fn decode_list(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let items: Vec<ByteVec> = crypto::decode(bytes)?;
    Ok(items.into_iter().map(Vec::from).collect())
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<_>> = text.chars().map(|digit| digit.to_digit(16)).collect();
    let (pairs, []) = digits.as_deref()?.as_chunks::<2>() else {
        return None;
    };
    Some(
        pairs
            .iter()
            .map(|[high, low]| (high << 4 | low) as u8)
            .collect(),
    )
}
