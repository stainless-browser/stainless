//! An encrypted, append-only record of what Stainless decided and did. See docs/audit-log.md.

mod adapters;
pub mod bundle;
mod crypto;
mod event;
pub mod keychain;
pub mod otlp;
mod redact;
mod settings;
mod store;

pub use crypto::{Recipient, Secret};
pub use event::{Actor, Entry, Event, EvidenceKind, EvidenceRef, Kind, Outcome, parse};
pub use keychain::Keychain;
pub use redact::{Finding, Redactor, Rules};
pub use settings::{Level, Settings};
pub use store::{Attachment, Checkpoint, Store};

#[cfg(test)]
mod tests;
