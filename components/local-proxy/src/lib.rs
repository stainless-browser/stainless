//! What the helper programs of the browser share: an HTTP proxy on this computer that only the
//! browser can use, a sandbox, and how the two talk. Each program adds its own [`Network`].

pub mod helper;
mod proxy;
pub mod sandbox;

pub use proxy::{Broken, Destination, Failure, Network, Password, Reader, Stream, Writer, serve};
