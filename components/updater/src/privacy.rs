//! Privacy settings that the user changed in the browser, for the audit log.
//!
//! Every value comes from a fixed set or is a number, so a site, a rule or a server name cannot
//! reach the log, not even by mistake.

use anyhow::{Context, Result, bail, ensure};

pub const COMMAND: &str = "record-privacy-change";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Change {
    /// Ads and trackers are blocked on sites without an exception.
    Blocker(bool),
    /// A site was added to or removed from the sites where nothing is blocked.
    BlockerException {
        added: bool,
    },
    /// The user's own rules, by their number.
    OwnRules(u32),
    /// The user's firewall rules, by their number.
    FirewallRules(u32),
    /// A regional list, by its language.
    RegionalList {
        language: String,
        on: bool,
    },
    /// The lists of dangerous sites.
    ThreatProtection(bool),
    /// Whether downloaded programs wait for the user's confirmation.
    HoldRiskyDownloads(bool),
    HttpsFirst(HttpsFirst),
    SecureDns(SecureDns),
    Proxy(Proxy),
    Vpn(Vpn),
    /// Whether certificates that were added in Keychain Access are trusted.
    KeychainCertificates(bool),
    /// The certificates that were added in the browser itself.
    OwnCertificates,
    Vault(Vault),
}

/// What happened to a vault, never what is in it or which item was used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Vault {
    Created,
    Deleted,
    RecoveryKey,
    Passphrase,
    TouchId,
    Imported,
    Exported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpsFirst {
    Off,
    Balanced,
    Strict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecureDns {
    Off,
    Automatic,
    Secure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Proxy {
    System,
    Direct,
    Own,
}

/// What happened to the profile's own VPN, never which server it is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Vpn {
    On,
    Off,
    Removed,
}

impl Change {
    /// Reads the arguments that the browser passes: the setting, then its new value.
    pub fn parse(arguments: &[String]) -> Result<Self> {
        let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
        Ok(match arguments.as_slice() {
            ["blocker", value] => Self::Blocker(switch(value)?),
            ["blocker-exception", "added"] => Self::BlockerException { added: true },
            ["blocker-exception", "removed"] => Self::BlockerException { added: false },
            ["own-rules", count] => {
                Self::OwnRules(count.parse().ok().context("Invalid number of rules")?)
            }
            ["firewall-rules", count] => Self::FirewallRules(
                count
                    .parse()
                    .ok()
                    .context("Invalid number of firewall rules")?,
            ),
            ["regional-list", language, value] => {
                ensure!(
                    language.len() == 2 && language.bytes().all(|byte| byte.is_ascii_lowercase()),
                    "Invalid list language"
                );
                Self::RegionalList {
                    language: (*language).into(),
                    on: switch(value)?,
                }
            }
            ["threat-protection", value] => Self::ThreatProtection(switch(value)?),
            ["hold-risky-downloads", value] => Self::HoldRiskyDownloads(switch(value)?),
            ["https-first", "off"] => Self::HttpsFirst(HttpsFirst::Off),
            ["https-first", "balanced"] => Self::HttpsFirst(HttpsFirst::Balanced),
            ["https-first", "strict"] => Self::HttpsFirst(HttpsFirst::Strict),
            ["secure-dns", "off"] => Self::SecureDns(SecureDns::Off),
            ["secure-dns", "automatic"] => Self::SecureDns(SecureDns::Automatic),
            ["secure-dns", "secure"] => Self::SecureDns(SecureDns::Secure),
            ["proxy", "system"] => Self::Proxy(Proxy::System),
            ["proxy", "direct"] => Self::Proxy(Proxy::Direct),
            ["proxy", "own"] => Self::Proxy(Proxy::Own),
            ["vpn", "on"] => Self::Vpn(Vpn::On),
            ["vpn", "off"] => Self::Vpn(Vpn::Off),
            ["vpn", "removed"] => Self::Vpn(Vpn::Removed),
            ["keychain-certificates", value] => Self::KeychainCertificates(switch(value)?),
            ["own-certificates", "changed"] => Self::OwnCertificates,
            ["vault", "created"] => Self::Vault(Vault::Created),
            ["vault", "deleted"] => Self::Vault(Vault::Deleted),
            ["vault", "recovery-key"] => Self::Vault(Vault::RecoveryKey),
            ["vault", "passphrase"] => Self::Vault(Vault::Passphrase),
            ["vault", "touch-id"] => Self::Vault(Vault::TouchId),
            ["vault", "imported"] => Self::Vault(Vault::Imported),
            ["vault", "exported"] => Self::Vault(Vault::Exported),
            // The arguments are not repeated: they could hold what must not be recorded.
            _ => bail!("Unknown privacy setting or value"),
        })
    }

    pub fn action(&self) -> &'static str {
        match self {
            Self::Blocker(_) => "blocker",
            Self::BlockerException { .. } => "blocker-exception",
            Self::OwnRules(_) => "own-rules",
            Self::FirewallRules(_) => "firewall-rules",
            Self::RegionalList { .. } => "regional-list",
            Self::ThreatProtection(_) => "threat-protection",
            Self::HoldRiskyDownloads(_) => "hold-risky-downloads",
            Self::HttpsFirst(_) => "https-first",
            Self::SecureDns(_) => "secure-dns",
            Self::Proxy(_) => "proxy",
            Self::Vpn(_) => "vpn",
            Self::KeychainCertificates(_) => "keychain-certificates",
            Self::OwnCertificates => "own-certificates",
            Self::Vault(Vault::Created | Vault::Deleted | Vault::Imported | Vault::Exported) => {
                "vault"
            }
            Self::Vault(Vault::RecoveryKey) => "vault-recovery-key",
            Self::Vault(Vault::Passphrase) => "vault-passphrase",
            Self::Vault(Vault::TouchId) => "vault-touch-id",
        }
    }

    pub fn result(&self) -> String {
        match self {
            Self::Blocker(on)
            | Self::RegionalList { on, .. }
            | Self::ThreatProtection(on)
            | Self::HoldRiskyDownloads(on)
            | Self::KeychainCertificates(on) => if *on { "on" } else { "off" }.into(),
            Self::BlockerException { added } => if *added { "added" } else { "removed" }.into(),
            Self::OwnRules(_)
            | Self::FirewallRules(_)
            | Self::OwnCertificates
            | Self::Vault(Vault::RecoveryKey | Vault::Passphrase | Vault::TouchId) => {
                "changed".into()
            }
            Self::Vault(Vault::Created) => "created".into(),
            Self::Vault(Vault::Deleted) => "deleted".into(),
            Self::Vault(Vault::Imported) => "imported".into(),
            Self::Vault(Vault::Exported) => "exported".into(),
            Self::HttpsFirst(HttpsFirst::Off) | Self::SecureDns(SecureDns::Off) => "off".into(),
            Self::HttpsFirst(HttpsFirst::Balanced) => "balanced".into(),
            Self::HttpsFirst(HttpsFirst::Strict) => "strict".into(),
            Self::SecureDns(SecureDns::Automatic) => "automatic".into(),
            Self::SecureDns(SecureDns::Secure) => "secure".into(),
            Self::Proxy(Proxy::System) => "system".into(),
            Self::Proxy(Proxy::Direct) => "direct".into(),
            Self::Proxy(Proxy::Own) => "own".into(),
            Self::Vpn(Vpn::On) => "on".into(),
            Self::Vpn(Vpn::Off) => "off".into(),
            Self::Vpn(Vpn::Removed) => "removed".into(),
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::Blocker(true) => "Ads and trackers are blocked.".into(),
            Self::Blocker(false) => "Ads and trackers are no longer blocked.".into(),
            Self::BlockerException { added: true } => {
                "Blocking was turned off for a site. The site is not recorded.".into()
            }
            Self::BlockerException { added: false } => {
                "Blocking was turned on again for a site. The site is not recorded.".into()
            }
            Self::FirewallRules(1) => "Your firewall rules changed: 1 rule applies.".into(),
            Self::FirewallRules(count) => {
                format!("Your firewall rules changed: {count} rules apply.")
            }
            Self::OwnRules(1) => "Your own blocker rules changed: 1 rule applies.".into(),
            Self::OwnRules(count) => {
                format!("Your own blocker rules changed: {count} rules apply.")
            }
            Self::RegionalList { language, on } => format!(
                "Regional blocking list {language} was turned {}.",
                if *on { "on" } else { "off" }
            ),
            Self::ThreatProtection(on) => format!(
                "Warnings about dangerous sites were turned {}.",
                if *on { "on" } else { "off" }
            ),
            Self::HoldRiskyDownloads(true) => {
                "Downloaded programs, installers and scripts always wait until you keep them."
                    .into()
            }
            Self::HoldRiskyDownloads(false) => {
                "Downloaded programs, installers and scripts no longer always wait.".into()
            }
            Self::HttpsFirst(HttpsFirst::Off) => "Unencrypted sites open without a warning.".into(),
            Self::HttpsFirst(HttpsFirst::Balanced) => {
                "Stainless warns before most unencrypted sites.".into()
            }
            Self::HttpsFirst(HttpsFirst::Strict) => {
                "Stainless warns before every unencrypted site.".into()
            }
            Self::SecureDns(SecureDns::Off) => "Secure DNS is off.".into(),
            Self::SecureDns(SecureDns::Automatic) => {
                "Secure DNS is used when it is available.".into()
            }
            Self::SecureDns(SecureDns::Secure) => {
                "Only secure DNS is used. The provider is not recorded.".into()
            }
            Self::Proxy(Proxy::System) => "This Mac's proxy settings are used.".into(),
            Self::Proxy(Proxy::Direct) => "No proxy is used.".into(),
            Self::Proxy(Proxy::Own) => {
                "Your own proxy is used. Its address is not recorded.".into()
            }
            Self::Vpn(Vpn::On) => {
                "Pages go only through your own VPN. Its server is not recorded.".into()
            }
            Self::Vpn(Vpn::Off) => "A VPN is set up, and it is off.".into(),
            Self::Vpn(Vpn::Removed) => "The VPN was removed.".into(),
            Self::KeychainCertificates(true) => {
                "Certificates added in Keychain Access are trusted.".into()
            }
            Self::KeychainCertificates(false) => {
                "Certificates added in Keychain Access are no longer trusted.".into()
            }
            Self::OwnCertificates => {
                "The certificates added in Stainless changed. Their names are not recorded.".into()
            }
            Self::Vault(Vault::Created) => "A vault was created.".into(),
            Self::Vault(Vault::Deleted) => "The vault was deleted with everything in it.".into(),
            Self::Vault(Vault::Imported) => "Items were imported into the vault.".into(),
            Self::Vault(Vault::Exported) => {
                "Everything in the vault was exported to an encrypted file.".into()
            }
            Self::Vault(Vault::RecoveryKey) => "The vault has a new recovery key.".into(),
            Self::Vault(Vault::Passphrase) => {
                "The vault's passphrase was set, changed or removed.".into()
            }
            Self::Vault(Vault::TouchId) => {
                "Unlocking the vault with Touch ID was set up, renewed or turned off.".into()
            }
        }
    }
}

fn switch(value: &str) -> Result<bool> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => bail!("Unknown privacy setting or value"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &str) -> Result<Change> {
        let arguments: Vec<_> = arguments.split(' ').map(str::to_owned).collect();
        Change::parse(&arguments)
    }

    #[test]
    fn describes_every_setting() {
        for (arguments, action, result) in [
            ("blocker off", "blocker", "off"),
            ("blocker-exception added", "blocker-exception", "added"),
            ("blocker-exception removed", "blocker-exception", "removed"),
            ("own-rules 12", "own-rules", "changed"),
            ("firewall-rules 3", "firewall-rules", "changed"),
            ("regional-list it on", "regional-list", "on"),
            ("threat-protection off", "threat-protection", "off"),
            ("hold-risky-downloads on", "hold-risky-downloads", "on"),
            ("hold-risky-downloads off", "hold-risky-downloads", "off"),
            ("https-first off", "https-first", "off"),
            ("https-first balanced", "https-first", "balanced"),
            ("https-first strict", "https-first", "strict"),
            ("secure-dns off", "secure-dns", "off"),
            ("secure-dns automatic", "secure-dns", "automatic"),
            ("secure-dns secure", "secure-dns", "secure"),
            ("proxy system", "proxy", "system"),
            ("proxy direct", "proxy", "direct"),
            ("proxy own", "proxy", "own"),
            ("vpn on", "vpn", "on"),
            ("vpn off", "vpn", "off"),
            ("vpn removed", "vpn", "removed"),
            ("keychain-certificates on", "keychain-certificates", "on"),
            ("own-certificates changed", "own-certificates", "changed"),
            ("vault created", "vault", "created"),
            ("vault deleted", "vault", "deleted"),
            ("vault recovery-key", "vault-recovery-key", "changed"),
            ("vault passphrase", "vault-passphrase", "changed"),
            ("vault touch-id", "vault-touch-id", "changed"),
            ("vault imported", "vault", "imported"),
            ("vault exported", "vault", "exported"),
        ] {
            let change = parse(arguments).unwrap();
            assert_eq!(change.action(), action, "{arguments}");
            assert_eq!(change.result(), result, "{arguments}");
            assert!(change.detail().ends_with('.'), "{arguments}");
        }
        assert!(
            parse("own-rules 1")
                .unwrap()
                .detail()
                .contains("1 rule applies")
        );
        assert!(
            parse("own-rules 0")
                .unwrap()
                .detail()
                .contains("0 rules apply")
        );
        assert!(
            parse("regional-list it on")
                .unwrap()
                .detail()
                .contains(" it ")
        );
    }

    #[test]
    fn refuses_anything_that_could_name_a_site() {
        for arguments in [
            "",
            "blocker",
            "blocker site.example",
            "blocker-exception site.example",
            "blocker-exception added site.example",
            "own-rules ||site.example^",
            "own-rules -1",
            "firewall-rules block site.example",
            "regional-list site.example on",
            "regional-list IT on",
            "secure-dns https://dns.example/query",
            "vault site.example",
            "vpn site.example",
            "vpn on site.example",
            "vault created site.example",
            "site.example on",
        ] {
            let error = format!("{:#}", parse(arguments).unwrap_err());
            assert!(!error.contains("example"), "{arguments}: {error}");
        }
    }
}
