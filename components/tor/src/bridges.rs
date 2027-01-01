//! Ways into the Tor network that are not public. Whoever reads a bridge can block it, so they are
//! in no error, log or argument of a program.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Hides what Tor sends, and is next to the program of Tor.
pub const TRANSPORT_PROGRAM: &str = "lyrebird";
pub(crate) const MAX_BRIDGES: usize = 30;
const MAX_LINE: usize = 2048;

/// What the sandbox of Tor has to let through. Each one includes those before it.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum Access {
    Relays,
    /// The program that hides what Tor sends. It is in the same sandbox.
    Program,
    /// Lookups of names, for bridges behind a website.
    Names,
    /// UDP, for connections to other browsers.
    Udp,
}

impl Access {
    const ALL: [(Self, &str); 4] = [
        (Self::Relays, "relays"),
        (Self::Program, "program"),
        (Self::Names, "names"),
        (Self::Udp, "udp"),
    ];

    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let known = Self::ALL.iter().find(|(_, known)| *known == name);
        known.map(|(access, _)| *access)
    }
}

/// Has no `Debug`, because bridges are secrets.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Bridges {
    /// As the user got them, one in each line.
    Given(Vec<String>),
    /// Those that come with Tor for everyone.
    Public { kind: String, file: PathBuf },
}

impl Bridges {
    /// The configuration of Tor for them.
    pub fn configure(&self) -> Result<(String, Access)> {
        let lines = match self {
            Self::Given(lines) => lines.clone(),
            Self::Public { kind, file } => public(kind, file)?,
        };
        ensure!(
            (1..=MAX_BRIDGES).contains(&lines.len()),
            "Tor cannot use that many bridges"
        );
        let mut text = String::from("UseBridges 1\n");
        let mut needed = Access::Relays;
        for line in &lines {
            needed = needed.max(access(line).context("A bridge has a form that is not known")?);
            text += &format!("Bridge {line}\n");
        }
        if needed > Access::Relays {
            // Tor takes no path with a space, and starts in the folder of the program.
            text += &format!(
                "ClientTransportPlugin obfs4,snowflake,webtunnel exec ./{TRANSPORT_PROGRAM}\n"
            );
        }
        Ok((text, needed))
    }
}

fn public(kind: &str, file: &Path) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct File {
        bridges: HashMap<String, Vec<String>>,
    }
    let text = std::fs::read(file).context("The bridges of Tor are missing")?;
    let mut file: File =
        serde_json::from_slice(&text).context("The bridges of Tor cannot be read")?;
    file.bridges
        .remove(kind)
        .context("Tor comes with no bridges of this kind")
}

/// What a bridge needs, or nothing if it is not one. The browser checks them in the same way.
pub(crate) fn access(line: &str) -> Option<Access> {
    let is_plain = |byte: u8| byte.is_ascii_graphic() && !b"\"#\\".contains(&byte) || byte == b' ';
    if line.len() > MAX_LINE || !line.bytes().all(is_plain) {
        return None;
    }
    let mut words = line.split(' ');
    let first = words.next()?;
    let (access, address) = match first {
        "obfs4" => (Access::Program, words.next()?),
        "webtunnel" => (Access::Names, words.next()?),
        "snowflake" => (Access::Udp, words.next()?),
        address => (Access::Relays, address),
    };
    let port = address.parse::<SocketAddr>().ok()?.port();
    let is_fingerprint =
        |word: &str| word.len() == 40 && word.bytes().all(|byte| byte.is_ascii_hexdigit());
    let mut rest = words.peekable();
    let has_fingerprint = rest.next_if(|word| is_fingerprint(word)).is_some();
    let fits = if access == Access::Relays {
        rest.next().is_none()
    } else {
        has_fingerprint
            && rest.all(|word| {
                word.split_once('=')
                    .is_some_and(|(name, value)| !name.is_empty() && !value.is_empty())
            })
    };
    (port != 0 && fits).then_some(access)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRINT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    #[test]
    fn knows_what_each_bridge_needs() {
        for (line, needed) in [
            ("192.0.2.1:443".to_owned(), Access::Relays),
            (format!("192.0.2.1:443 {PRINT}"), Access::Relays),
            (format!("[2001:db8::1]:443 {PRINT}"), Access::Relays),
            (
                format!("obfs4 192.0.2.1:443 {PRINT} cert=a+b/c== iat-mode=0"),
                Access::Program,
            ),
            (
                format!("webtunnel [2001:db8::1]:443 {PRINT} url=https://site.example/path"),
                Access::Names,
            ),
            (
                format!(
                    "snowflake 192.0.2.3:80 {PRINT} fronts=a.example,b.example ice=stun:c.example:3478"
                ),
                Access::Udp,
            ),
        ] {
            assert_eq!(access(&line), Some(needed), "{line}");
        }
        for line in [
            String::new(),
            "192.0.2.1".into(),
            "192.0.2.1:0".into(),
            "site.example:443".into(),
            "192.0.2.1:443 0123".into(),
            format!("192.0.2.1:443 {PRINT} cert=a"),
            format!("Bridge 192.0.2.1:443 {PRINT}"),
            format!("obfs4 192.0.2.1:443 cert=a {PRINT}"),
            format!("obfs4 192.0.2.1:443 {PRINT} cert"),
            format!("obfs4  192.0.2.1:443 {PRINT} cert=a"),
            format!("meek_lite 192.0.2.1:443 {PRINT} url=https://site.example/"),
            format!("obfs4 192.0.2.1:443 {PRINT} cert=a\nControlPort 9051"),
            format!("obfs4 192.0.2.1:443 {PRINT} cert=a\rControlPort=9051"),
            format!("obfs4 192.0.2.1:443 {PRINT} cert=a#b"),
            format!("obfs4 192.0.2.1:443 {PRINT} cert={}", "a".repeat(MAX_LINE)),
        ] {
            assert_eq!(access(&line), None, "{line}");
        }
    }

    #[test]
    fn writes_the_configuration_of_tor() {
        let given = Bridges::Given(vec![format!("192.0.2.1:443 {PRINT}")]);
        let (text, needed) = given.configure().unwrap();
        assert_eq!(
            text,
            format!("UseBridges 1\nBridge 192.0.2.1:443 {PRINT}\n")
        );
        assert_eq!(needed, Access::Relays);

        let file = tempfile::NamedTempFile::new().unwrap();
        let line = format!("obfs4 192.0.2.1:443 {PRINT} cert=a");
        let bridges = serde_json::json!({"bridges": {"obfs4": [line], "none": []}});
        std::fs::write(file.path(), bridges.to_string()).unwrap();
        let public = |kind: &str| Bridges::Public {
            kind: kind.into(),
            file: file.path().into(),
        };
        let (text, needed) = public("obfs4").configure().unwrap();
        assert!(text.contains(&format!("Bridge {line}\nClientTransportPlugin obfs4,")));
        assert_eq!(needed, Access::Program);
        assert!(public("none").configure().is_err());
        assert!(public("other").configure().is_err());

        // The error does not repeat it.
        let error = Bridges::Given(vec!["secret".into()]).configure();
        assert!(!format!("{:#}", error.unwrap_err()).contains("secret"));
        assert!(Bridges::Given(vec![]).configure().is_err());
    }

    #[test]
    fn names_every_access() {
        for (access, name) in Access::ALL {
            assert_eq!(access.name(), name);
            assert_eq!(Access::from_name(name), Some(access));
        }
        assert_eq!(Access::from_name("all"), None);
    }
}
