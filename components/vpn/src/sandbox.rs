//! What the VPN helper may still do.

/// Only UDP leaves this computer, and only programs on this computer can connect. So there is no
/// way to contact a site except through the VPN. The rest is for finding the VPN server's address.
const PROFILE: &std::ffi::CStr = c"
(version 1)
(deny default)
(allow network-bind (local udp \"*:*\"))
(allow network-outbound (remote udp \"*:*\"))
(allow network-inbound (local tcp \"localhost:*\"))
(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))
(allow file-read* (literal \"/private/etc/hosts\") (literal \"/private/etc/resolv.conf\"))
(allow file-read-metadata (literal \"/etc\") (literal \"/var\") (literal \"/private/var/run/mDNSResponder\"))
(allow file-read-data (literal \"/dev/urandom\"))
(allow sysctl-read)
(allow system-socket)
";

/// For the whole process, and for good. The TCP listener has to be there already.
pub fn enter() -> std::io::Result<()> {
    stainless_local_proxy::sandbox::enter(PROFILE)
}
