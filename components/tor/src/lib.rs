//! Connections through a Tor that runs on this computer. docs/tor-design.md explains it.
//!
//! [`Tor`] opens them, each website on circuits of its own. The browser uses it as a proxy on this
//! computer. Nothing here looks up a name or contacts anything except Tor.

pub mod ask;
pub mod bridges;
pub mod own;
pub mod sandbox;
mod socks;
mod tor;

pub use stainless_local_proxy::{Password, serve};
pub use tor::{Address, OpenError, State, Tor};
