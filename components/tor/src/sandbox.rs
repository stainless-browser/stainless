//! What the Tor helper and Tor itself may still do.

use crate::Address;
use std::ffi::CString;
use std::io::{Error, Result};
use std::path::Path;

/// Takes the helper everything but the way to Tor, for good. The TCP listener has to be there already.
///
/// There is no way to contact a site or to look up a name except through Tor.
pub fn enter(tor: &Address) -> Result<()> {
    let way = match tor {
        Address::Port(address) => format!(
            "(allow network-outbound (remote tcp \"localhost:{}\"))",
            address.port()
        ),
        Address::Socket(path) => {
            let folder = path.parent().ok_or_else(|| Error::other("no folder"))?;
            // The folder goes away with the helper.
            format!(
                "(allow network-outbound (literal {}))
(allow file-read* file-write-unlink (subpath {}))",
                quoted(path)?,
                quoted(folder)?
            )
        }
    };
    start(format!(
        "(version 1)
(deny default)
(allow network-inbound (local tcp \"localhost:*\"))
{way}
(allow file-read-data (literal \"/dev/urandom\"))
(allow sysctl-read)
(allow system-socket)
"
    ))
}

/// For the process that becomes Tor. It reaches relays over TCP, looks up no names, and reads and
/// writes only its own two folders.
pub fn enter_for_tor(program: &Path, data: &Path, sockets: &Path) -> Result<()> {
    let folder = program.parent().ok_or_else(|| Error::other("no folder"))?;
    start(format!(
        "(version 1)
(deny default)
(import \"system.sb\")
(allow process-exec (literal {program}))
(allow file-read* file-map-executable (subpath {folder}))
(allow file-read* file-write* (subpath {data}) (subpath {sockets}))
(allow file-read-metadata)
(allow file-read-data file-write-data (literal \"/dev/null\"))
(allow network-bind network-inbound (subpath {sockets}))
(allow network-outbound (remote tcp))
(allow sysctl-read)
(allow system-socket)
",
        program = quoted(program)?,
        folder = quoted(folder)?,
        data = quoted(data)?,
        sockets = quoted(sockets)?,
    ))
}

fn start(profile: String) -> Result<()> {
    stainless_local_proxy::sandbox::enter(&CString::new(profile)?)
}

fn quoted(path: &Path) -> Result<String> {
    path.to_str()
        .filter(|path| !path.contains(['"', '\\', '\n']))
        .map(|path| format!("\"{path}\""))
        .ok_or_else(|| Error::other("a folder has a name that the sandbox does not take"))
}
