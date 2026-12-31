//! A WireGuard connection without a network device of the system. docs/vpn-design.md explains it.
//!
//! [`Tunnel`] opens TCP connections inside the VPN. The browser uses it as a proxy on this computer.

mod config;
pub mod sandbox;
mod tunnel;

pub use config::{Config, ConfigError, Endpoint, MAX_CONFIG, Skipped};
pub use stainless_local_proxy::{Password, serve};
pub use tunnel::{OpenError, State, Stream, Tunnel};
