//! The server of Stainless sync. It keeps encrypted data for groups of devices and passes it on.
//! It has no key, and the devices check everything that it sends. docs/sync-protocol.md describes
//! the requests.

mod mailbox;
mod server;
mod store;

pub use server::{Limits, Settings, serve};
pub use store::{Refusal, Store};

pub fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}
