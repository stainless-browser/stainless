//! What the Tor helper may still do.

use std::ffi::CString;

/// For the whole process, and for good. The TCP listener has to be there already.
///
/// Only the port of Tor on this computer can be reached, so there is no way to contact a site or
/// to look up a name except through Tor.
pub fn enter(tor_port: u16) -> std::io::Result<()> {
    let profile = CString::new(format!(
        "(version 1)
(deny default)
(allow network-inbound (local tcp \"localhost:*\"))
(allow network-outbound (remote tcp \"localhost:{tor_port}\"))
(allow file-read-data (literal \"/dev/urandom\"))
(allow sysctl-read)
(allow system-socket)
"
    ))?;
    stainless_local_proxy::sandbox::enter(&profile)
}
