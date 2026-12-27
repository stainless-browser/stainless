//! The format and keys of Stainless sync, for clients and servers. docs/sync-protocol.md describes
//! the bytes.
//!
//! A server only needs [`Group`] and [`Sealed`], which hold nothing secret.

mod base32;
mod crypto;
mod data;
mod group;
mod keys;
mod pairing;
mod request;
#[cfg(test)]
mod tests;

pub use data::{
    Checked, Kind, KindName, MAX_BATCH, MAX_SNAPSHOT, Opened, Position, Progress, Sealed,
};
pub use group::{Change, Entry, Group, MAX_ENTRY, MAX_MEMBERS};
pub use keys::{GroupKeys, Member, RecoveryKey, Role, SecretKeys};
pub use pairing::{JoinAnswer, JoinRequest, MAX_DEVICE_NAME, MAX_PAIRING, PairingCode};
pub use request::{
    Authorization, Page, Request, StoredBatch, decode_list, encode_list, from_hex, to_hex,
};

/// The only version of the format so far.
pub const VERSION: u64 = 1;

/// Random for a group, and the start of the hash of its keys for a member.
pub type Id = [u8; 16];
pub type Hash = [u8; 32];

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    #[error("The sync data is damaged")]
    Damaged,
    #[error("The sync data is too large")]
    TooLarge,
    #[error("The sync data is from a newer version of Stainless")]
    NewerVersion,
    #[error("The sync data belongs to another group")]
    OtherGroup,
    #[error("A signature in the sync data is wrong")]
    BadSignature,
    #[error("The sync data is from a device that does not belong to the group")]
    NotAMember,
    #[error("The change to the list of devices is not allowed")]
    NotAllowed,
    #[error("The change does not follow the last entry of the list of devices")]
    NotNext,
    #[error("The server showed this device another list of devices")]
    Forked,
    #[error("The list of devices is not up to date")]
    MissingEntries,
    #[error("Earlier changes of the same device are missing")]
    MissingBatches,
    #[error("This device has no key for the sync data")]
    NoKey,
    #[error("The clock of this device and the server's differ by more than 5 minutes")]
    WrongTime,
    #[error("The computer cannot do the encryption")]
    Crypto,
}

pub type Result<T> = std::result::Result<T, Error>;
