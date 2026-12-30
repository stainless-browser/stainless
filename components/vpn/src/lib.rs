//! A WireGuard connection without a network device of the system. docs/vpn-design.md explains it.
//!
//! [`Tunnel`] opens TCP connections inside the VPN, and [`serve`] offers them to the browser as an
//! HTTP proxy on this computer.

mod config;
mod proxy;
pub mod sandbox;
mod tunnel;

pub use config::{Config, ConfigError, Endpoint, MAX_CONFIG, Skipped};
pub use proxy::{Password, serve};
pub use tunnel::{OpenError, State, Stream, Tunnel};
