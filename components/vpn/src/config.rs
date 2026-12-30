//! Reads the configuration file of WireGuard. Errors name the line, never what is in it.

use base64::{Engine, engine::general_purpose::STANDARD};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAX_CONFIG: usize = 64 * 1024;
/// Tunnel servers are often behind a router, and this keeps the way back open.
const DEFAULT_KEEPALIVE: u16 = 25;
const DEFAULT_MTU: usize = 1420;
/// The least that IPv6 allows, and more than IPv4 needs.
const MIN_MTU: usize = 1280;
const MAX_DNS: usize = 2;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum ConfigError {
    #[error("The file is too large")]
    TooLarge,
    #[error("Line {0} is not part of a WireGuard configuration")]
    BadLine(usize),
    #[error("Line {0} has a value that cannot be read")]
    BadValue(usize),
    #[error("Line {0} sets something for the second time")]
    Repeated(usize),
    #[error("The file has more than one server")]
    SeveralPeers,
    #[error("The file has no {0}")]
    Missing(&'static str),
    #[error(
        "The file does not send everything through the VPN: AllowedIPs has to contain 0.0.0.0/0"
    )]
    NotEverything,
}

/// What the file contains that Stainless does not do.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct Skipped {
    /// Commands to run when the VPN starts or stops. They are never run.
    pub commands: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Endpoint {
    Address(SocketAddr),
    Name(String, u16),
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Key(pub [u8; 32]);

/// Has no `Debug`, so that its keys do not end up in a log.
pub struct Config {
    pub(crate) private_key: Key,
    pub(crate) public_key: [u8; 32],
    pub(crate) preshared_key: Option<Key>,
    pub endpoint: Endpoint,
    pub ipv4: Ipv4Addr,
    /// Only if the VPN also carries all of IPv6.
    pub ipv6: Option<Ipv6Addr>,
    pub dns: Vec<IpAddr>,
    pub mtu: usize,
    pub keepalive: u16,
    pub skipped: Skipped,
}

#[derive(PartialEq, Clone, Copy)]
enum Section {
    None,
    Interface,
    Peer,
}

#[derive(Default)]
struct Found {
    private_key: Option<Key>,
    public_key: Option<Key>,
    preshared_key: Option<Key>,
    endpoint: Option<Endpoint>,
    mtu: Option<usize>,
    keepalive: Option<u16>,
    addresses: Vec<IpAddr>,
    dns: Vec<IpAddr>,
    allowed: Vec<(IpAddr, u8)>,
    skipped: Skipped,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        if text.len() > MAX_CONFIG {
            return Err(ConfigError::TooLarge);
        }
        let mut found = Found::default();
        let mut section = Section::None;
        let mut peers = 0;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            if line.eq_ignore_ascii_case("[interface]") {
                section = Section::Interface;
                continue;
            }
            if line.eq_ignore_ascii_case("[peer]") {
                section = Section::Peer;
                peers += 1;
                if peers > 1 {
                    return Err(ConfigError::SeveralPeers);
                }
                continue;
            }
            let (name, value) = line.split_once('=').ok_or(ConfigError::BadLine(number))?;
            found.read(section, name.trim(), value.trim(), number)?;
        }
        found.finish()
    }
}

impl Found {
    fn read(
        &mut self,
        section: Section,
        name: &str,
        value: &str,
        line: usize,
    ) -> Result<(), ConfigError> {
        let bad = ConfigError::BadValue(line);
        match (section, name.to_ascii_lowercase().as_str()) {
            (Section::Interface, "privatekey") => {
                once(&mut self.private_key, key(value).ok_or(bad)?, line)
            }
            (Section::Interface, "address") => {
                for part in list(value) {
                    self.addresses.push(range(part).ok_or(bad)?.0);
                }
                Ok(())
            }
            (Section::Interface, "dns") => {
                // Names among them are search domains, which pages do not need.
                for part in list(value) {
                    match part.parse() {
                        Ok(address) => self.dns.push(address),
                        Err(_) if is_name(part) => {}
                        Err(_) => return Err(bad),
                    }
                }
                Ok(())
            }
            (Section::Interface, "mtu") => {
                let mtu = value
                    .parse()
                    .ok()
                    .filter(|mtu| (MIN_MTU..=1500).contains(mtu));
                once(&mut self.mtu, mtu.ok_or(bad)?, line)
            }
            (Section::Interface, "preup" | "postup" | "predown" | "postdown") => {
                self.skipped.commands = true;
                Ok(())
            }
            (Section::Interface, "table" | "fwmark" | "listenport" | "saveconfig") => Ok(()),
            (Section::Peer, "publickey") => {
                once(&mut self.public_key, key(value).ok_or(bad)?, line)
            }
            (Section::Peer, "presharedkey") => {
                once(&mut self.preshared_key, key(value).ok_or(bad)?, line)
            }
            (Section::Peer, "endpoint") => {
                once(&mut self.endpoint, endpoint(value).ok_or(bad)?, line)
            }
            (Section::Peer, "allowedips") => {
                for part in list(value) {
                    self.allowed.push(range(part).ok_or(bad)?);
                }
                Ok(())
            }
            (Section::Peer, "persistentkeepalive") => {
                let seconds = if value.eq_ignore_ascii_case("off") {
                    0
                } else {
                    value.parse().map_err(|_| bad)?
                };
                once(&mut self.keepalive, seconds, line)
            }
            _ => Err(ConfigError::BadLine(line)),
        }
    }

    fn finish(self) -> Result<Config, ConfigError> {
        let covers = |all: IpAddr| self.allowed.contains(&(all, 0));
        if !covers(Ipv4Addr::UNSPECIFIED.into()) {
            return Err(ConfigError::NotEverything);
        }
        let ipv4 = self.addresses.iter().find_map(|address| match address {
            IpAddr::V4(address) => Some(*address),
            IpAddr::V6(_) => None,
        });
        let ipv6 = self
            .addresses
            .iter()
            .find_map(|address| match address {
                IpAddr::V4(_) => None,
                IpAddr::V6(address) => Some(*address),
            })
            .filter(|_| covers(Ipv6Addr::UNSPECIFIED.into()));
        let mut dns = self.dns;
        dns.retain(|server| server.is_ipv4() || ipv6.is_some());
        dns.truncate(MAX_DNS);
        if dns.is_empty() {
            return Err(ConfigError::Missing("DNS server"));
        }
        Ok(Config {
            private_key: self.private_key.ok_or(ConfigError::Missing("PrivateKey"))?,
            public_key: self.public_key.ok_or(ConfigError::Missing("PublicKey"))?.0,
            preshared_key: self.preshared_key,
            endpoint: self.endpoint.ok_or(ConfigError::Missing("Endpoint"))?,
            ipv4: ipv4.ok_or(ConfigError::Missing("IPv4 address"))?,
            ipv6,
            dns,
            mtu: self.mtu.unwrap_or(DEFAULT_MTU),
            keepalive: self
                .keepalive
                .filter(|seconds| *seconds > 0)
                .unwrap_or(DEFAULT_KEEPALIVE),
            skipped: self.skipped,
        })
    }
}

fn once<T>(slot: &mut Option<T>, value: T, line: usize) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::Repeated(line));
    }
    *slot = Some(value);
    Ok(())
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

fn key(value: &str) -> Option<Key> {
    let bytes = Zeroizing::new(STANDARD.decode(value).ok()?);
    Some(Key(bytes.as_slice().try_into().ok()?))
}

fn range(value: &str) -> Option<(IpAddr, u8)> {
    let (address, bits) = match value.split_once('/') {
        Some((address, bits)) => (address, Some(bits)),
        None => (value, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let most = if address.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        Some(bits) => bits.parse().ok().filter(|bits| *bits <= most)?,
        None => most,
    };
    Some((address, bits))
}

pub(crate) fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.trim_end_matches('.').split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
}

fn endpoint(value: &str) -> Option<Endpoint> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return (address.port() != 0).then_some(Endpoint::Address(address));
    }
    let (name, port) = value.rsplit_once(':')?;
    let port = port.parse().ok().filter(|port| *port != 0)?;
    // Something like 1.2.3 or 300.1.1.1 is a broken address.
    (is_name(name) && name.contains(|c: char| c.is_ascii_alphabetic()))
        .then(|| Endpoint::Name(name.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    fn file() -> String {
        format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1\n\n\
             [Peer]\nPublicKey = {KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example:51820\n"
        )
    }
    fn error(text: &str) -> ConfigError {
        Config::parse(text).err().expect("the file must be refused")
    }

    /// Not one may stop the program, and an answer never quotes the key.
    #[test]
    fn survives_broken_files() {
        let good = file();
        // Always the same, so that a failure can be repeated.
        let mut random = 0x2545_f491_4f6c_dd1d_u64;
        let mut below = |limit: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            usize::try_from(random % limit as u64).unwrap()
        };
        let pieces = [
            "[", "]", "=", "\n", "/", ":", ",", "#", "\0", "é", "99999", "-1", "::", "[Peer]", KEY,
        ];
        let mut refused = 0;
        for _ in 0..20_000 {
            let mut text: Vec<char> = good.chars().collect();
            for _ in 0..=below(4) {
                let at = below(text.len());
                let end = (at + below(12)).min(text.len());
                let piece = if below(3) == 0 {
                    ""
                } else {
                    pieces[below(pieces.len())]
                };
                text.splice(at..end, piece.chars());
            }
            if let Err(error) = Config::parse(&text.iter().collect::<String>()) {
                refused += 1;
                assert!(!error.to_string().contains(&KEY[..8]), "{error}");
            }
        }
        // Some of the changes only touch a comment, a space or a name.
        assert!((10_000..20_000).contains(&refused), "{refused}");
    }

    #[test]
    fn reads_what_providers_give_out() {
        let text = format!(
            "\u{feff}# a comment with {KEY}\r\n[interface]\r\nprivatekey={KEY}\r\n\
             Address = 10.9.0.2/32, fd00::2/128 # two\r\nDNS = 10.9.0.1, fd00::1, corp.example\r\n\
             MTU = 1380\r\nTable = off\r\n[PEER]\r\nPublicKey = {KEY}\r\nPresharedKey = {KEY}\r\n\
             AllowedIPs = 0.0.0.0/0\r\nAllowedIPs = ::/0\r\nEndpoint = [2001:db8::1]:51820\r\n\
             PersistentKeepalive = 15\r\n"
        );
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.private_key.0, [1; 32]);
        assert!(config.preshared_key.is_some());
        assert_eq!(
            config.endpoint,
            Endpoint::Address("[2001:db8::1]:51820".parse().unwrap())
        );
        assert_eq!(config.ipv4, Ipv4Addr::new(10, 9, 0, 2));
        assert_eq!(config.ipv6, Some("fd00::2".parse().unwrap()));
        assert_eq!(config.dns.len(), 2);
        assert_eq!((config.mtu, config.keepalive), (1380, 15));
        assert_eq!(config.skipped, Skipped::default());
    }

    #[test]
    fn has_defaults_and_keeps_the_way_back_open() {
        let config = Config::parse(&file()).unwrap();
        assert_eq!(config.endpoint, Endpoint::Name("vpn.example".into(), 51820));
        assert_eq!(
            (config.mtu, config.keepalive, config.ipv6),
            (1420, 25, None)
        );
        let off = file() + "PersistentKeepalive = off\n";
        assert_eq!(Config::parse(&off).unwrap().keepalive, 25);
    }

    #[test]
    fn says_that_it_left_out_commands() {
        let text = file().replace("DNS =", "PostUp = touch /tmp/x; echo = y\nDNS =");
        assert!(Config::parse(&text).unwrap().skipped.commands);
    }

    #[test]
    fn needs_everything_in_the_tunnel() {
        for part in ["0.0.0.0/1, 128.0.0.0/1", "10.0.0.0/8", "::/0", "1.1.1.1/0"] {
            let text = file().replace("0.0.0.0/0, ::/0", part);
            assert_eq!(error(&text), ConfigError::NotEverything, "{part}");
        }
        // IPv6 that the server does not carry must not be tried.
        let text = file().replace("10.9.0.2/32", "10.9.0.2/32, fd00::2/128");
        assert!(Config::parse(&text).unwrap().ipv6.is_some());
        let text = text.replace("0.0.0.0/0, ::/0", "0.0.0.0/0");
        assert!(Config::parse(&text).unwrap().ipv6.is_none());
    }

    #[test]
    fn says_what_is_missing() {
        for (line, missing) in [
            ("PrivateKey", "PrivateKey"),
            ("PublicKey", "PublicKey"),
            ("Endpoint", "Endpoint"),
            ("Address", "IPv4 address"),
            ("DNS", "DNS server"),
        ] {
            let text: String = file()
                .lines()
                .filter(|l| !l.starts_with(line))
                .map(|l| format!("{l}\n"))
                .collect();
            assert_eq!(error(&text), ConfigError::Missing(missing));
        }
        // A DNS server that only IPv6 reaches is none.
        let text = file().replace("DNS = 10.9.0.1", "DNS = fd00::1");
        assert_eq!(error(&text), ConfigError::Missing("DNS server"));
    }

    #[test]
    fn names_the_line_of_a_mistake_but_not_its_text() {
        let cases = [
            (
                "DNS = 10.9.0.1",
                "DNS = 10.9.0.1\nWhatever = secret",
                ConfigError::BadLine(5),
            ),
            ("DNS = 10.9.0.1", "no equals sign", ConfigError::BadLine(4)),
            (
                "DNS = 10.9.0.1",
                "DNS = 1.2.3.4/33",
                ConfigError::BadValue(4),
            ),
            ("10.9.0.2/32", "10.9.0.2/33", ConfigError::BadValue(3)),
            ("DNS = 10.9.0.1", "MTU = 1000", ConfigError::BadValue(4)),
            ("vpn.example:51820", "vpn.example", ConfigError::BadValue(9)),
            (
                "vpn.example:51820",
                "vpn.example:0",
                ConfigError::BadValue(9),
            ),
            (
                "vpn.example:51820",
                "300.1.1.1:51820",
                ConfigError::BadValue(9),
            ),
            ("vpn.example:51820", "a b:51820", ConfigError::BadValue(9)),
            ("[Interface]\n", "", ConfigError::BadLine(1)),
            ("[Peer]", "[Peer]\n[Peer]", ConfigError::SeveralPeers),
        ];
        for (from, to, expected) in cases {
            assert_eq!(error(&file().replace(from, to)), expected, "{to}");
        }
        let short = file().replacen(KEY, "c2VjcmV0", 1);
        assert_eq!(error(&short), ConfigError::BadValue(2));
        assert!(!error(&short).to_string().contains("c2VjcmV0"));
        let twice = file() + "PublicKey = " + KEY;
        assert_eq!(error(&twice), ConfigError::Repeated(10));
        assert_eq!(error(&"#".repeat(MAX_CONFIG + 1)), ConfigError::TooLarge);
    }

    #[test]
    fn survives_damaged_files() {
        let good = file();
        for cut in 0..good.len() {
            let _ = Config::parse(&good[..cut]);
            let mut bytes = good.clone().into_bytes();
            bytes[cut] = bytes[cut].wrapping_mul(31).wrapping_add(7);
            let _ = Config::parse(&String::from_utf8_lossy(&bytes));
        }
    }
}
