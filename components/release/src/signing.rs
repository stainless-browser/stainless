//! Publisher signatures for the update feed. See docs/update-signing.md.

use crate::{Asset, Product, UpdateFeed, is_hex};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

/// These keep a signature from being valid for any other kind of document.
const DOMAIN: &[u8] = b"stainless-update-statement-v1\n";
const PATCHES_DOMAIN: &[u8] = b"stainless-update-patches-v1\n";
const SOURCE_POLICY: &str = include_str!("../update-trust.json");
const MAX_SIGNATURES: usize = 4;
const DAY: u64 = 24 * 60 * 60;
pub const VALIDITY: u64 = 90 * DAY;
const CLOCK_TOLERANCE: u64 = DAY;

/// The reviewed signing policy in components/release/update-trust.json.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    schema_version: u32,
    release_key: Option<String>,
    recovery_key: Option<String>,
    /// Oldest build with every critical security fix, or 0.
    pub security_floor: u64,
    pub revoked_keys: Vec<String>,
}

/// Public keys compiled into the app, as lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    pub release: String,
    /// Also accepted for releases, and the only key that can revoke the release key.
    pub recovery: String,
}

impl Policy {
    pub fn source() -> Result<Self> {
        Self::parse(SOURCE_POLICY)
    }

    fn parse(text: &str) -> Result<Self> {
        let policy: Self = serde_json::from_str(text).context("Malformed update-trust.json")?;
        ensure!(policy.schema_version == 1, "Unsupported update-trust.json");
        let keys = policy.keys()?;
        for key in &policy.revoked_keys {
            ensure!(is_hex(key, 64), "Revoked keys must be 64 hex digits");
            ensure!(
                keys.as_ref()
                    .is_some_and(|keys| *key != keys.release && *key != keys.recovery),
                "A pinned key cannot be revoked; replace it first"
            );
        }
        Ok(policy)
    }

    /// None until the maintainer pins keys: updates then stay unsigned.
    pub fn keys(&self) -> Result<Option<Keys>> {
        let (release, recovery) = match (&self.release_key, &self.recovery_key) {
            (None, None) => return Ok(None),
            (Some(release), Some(recovery)) => (release.clone(), recovery.clone()),
            _ => anyhow::bail!("Pin both the release key and the recovery key, or neither"),
        };
        ensure!(
            is_hex(&release, 64) && is_hex(&recovery, 64),
            "Update keys must be 64 lowercase hex digits"
        );
        ensure!(
            release != recovery,
            "The recovery key must differ from the release key"
        );
        Ok(Some(Keys { release, recovery }))
    }
}

/// What the publisher signs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    schema_version: u32,
    /// Unix seconds.
    pub issued: u64,
    pub expires: u64,
    pub security_floor: u64,
    pub revoked_keys: Vec<String>,
    pub feed: UpdateFeed,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema_version: u32,
    /// The statement's exact JSON text, so that nothing has to be re-encoded to verify it.
    signed: String,
    signatures: Vec<Signature>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    public_key: String,
    signature: String,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn from_hex(value: &str, bytes: usize) -> Result<Vec<u8>> {
    ensure!(is_hex(value, bytes * 2), "Expected {bytes} bytes as hex");
    (0..value.len())
        .step_by(2)
        .map(|index| Ok(u8::from_str_radix(&value[index..index + 2], 16)?))
        .collect()
}

pub fn public_key(pair: &Ed25519KeyPair) -> String {
    hex(pair.public_key().as_ref())
}

fn message(domain: &[u8], text: &str) -> Vec<u8> {
    [domain, text.as_bytes()].concat()
}

impl Envelope {
    fn seal(domain: &[u8], signed: String, pairs: &[Ed25519KeyPair]) -> Result<Vec<u8>> {
        let signatures = pairs
            .iter()
            .map(|pair| Signature {
                public_key: public_key(pair),
                signature: hex(pair.sign(&message(domain, &signed)).as_ref()),
            })
            .collect();
        Ok(serde_json::to_vec_pretty(&Self {
            schema_version: 1,
            signed,
            signatures,
        })?)
    }

    /// Returns the text only if a pinned key that is not in `revoked` signed it, and whether
    /// that was the recovery key.
    fn open(
        domain: &[u8],
        bytes: &[u8],
        keys: &Keys,
        revoked: &[String],
    ) -> Result<(String, bool)> {
        let envelope: Self =
            serde_json::from_slice(bytes).context("Malformed signed update feed")?;
        ensure!(
            envelope.schema_version == 1,
            "Unsupported signed update feed"
        );
        ensure!(
            envelope.signatures.len() <= MAX_SIGNATURES,
            "Too many update signatures"
        );
        let message = message(domain, &envelope.signed);
        let signed_by = |key: &String| {
            !revoked.contains(key)
                && envelope.signatures.iter().any(|entry| {
                    entry.public_key == *key
                        && matches!(
                            (from_hex(key, 32), from_hex(&entry.signature, 64)),
                            (Ok(key), Ok(signature)) if UnparsedPublicKey::new(&ED25519, &key)
                                .verify(&message, &signature)
                                .is_ok()
                        )
                })
        };
        let recovery = signed_by(&keys.recovery);
        ensure!(
            recovery || signed_by(&keys.release),
            "The update is not signed by a trusted Stainless key"
        );
        Ok((envelope.signed, recovery))
    }
}

impl Statement {
    pub fn new(feed: UpdateFeed, policy: &Policy, now: u64) -> Self {
        Self {
            schema_version: 1,
            issued: now,
            expires: now + VALIDITY,
            security_floor: policy.security_floor,
            revoked_keys: policy.revoked_keys.clone(),
            feed,
        }
    }

    pub fn sign(&self, pairs: &[Ed25519KeyPair]) -> Result<Vec<u8>> {
        Envelope::seal(DOMAIN, serde_json::to_string(self)?, pairs)
    }

    /// Returns the statement only if a pinned key that is not in `revoked` signed it, and it
    /// is valid at `now`.
    pub fn verify(bytes: &[u8], keys: &Keys, revoked: &[String], now: u64) -> Result<Self> {
        let (signed, recovery) = Envelope::open(DOMAIN, bytes, keys, revoked)?;
        let statement: Self =
            serde_json::from_str(&signed).context("Malformed signed update statement")?;
        ensure!(
            statement.schema_version == 1,
            "Unsupported signed update statement"
        );
        statement.feed.validate()?;
        ensure!(
            statement.expires > statement.issued,
            "The signed update has an invalid lifetime"
        );
        ensure!(
            statement.issued <= now.saturating_add(CLOCK_TOLERANCE),
            "The signed update is dated in the future. Check this Mac's date and time"
        );
        ensure!(
            now < statement.expires,
            "The signed update has expired. Wait for a newer preview, and check this Mac's date and time"
        );
        ensure!(
            statement.security_floor <= statement.feed.release.build,
            "The signed update is older than its own security floor"
        );
        ensure!(
            statement.revoked_keys.is_empty() || recovery,
            "Only the recovery key can revoke an update key"
        );
        ensure!(
            statement
                .revoked_keys
                .iter()
                .all(|key| is_hex(key, 64) && *key != keys.recovery),
            "The signed update has an invalid key revocation"
        );
        Ok(statement)
    }
}

/// A smaller download that turns one older version into the newest one.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    pub from: Product,
    pub asset: Asset,
}

pub fn patch_name(from: &Product, to: &Product) -> String {
    format!(
        "Stainless-{}-from-{}-macos-arm64.patch",
        to.version, from.version
    )
}

/// The signed list of patches for one release. It is a file of its own because installed
/// versions refuse a feed with fields that they do not know.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Patches {
    schema_version: u32,
    /// Binds the list to one release and its exact full package.
    feed: UpdateFeed,
    pub patches: Vec<Patch>,
}

impl Patches {
    pub fn new(feed: UpdateFeed, patches: Vec<Patch>) -> Self {
        Self {
            schema_version: 1,
            feed,
            patches,
        }
    }

    pub fn sign(&self, pairs: &[Ed25519KeyPair]) -> Result<Vec<u8>> {
        self.validate()?;
        Envelope::seal(PATCHES_DOMAIN, serde_json::to_string(self)?, pairs)
    }

    /// `feed` must already be verified: its statement decides whether the release is current.
    pub fn verify(
        bytes: &[u8],
        keys: &Keys,
        revoked: &[String],
        feed: &UpdateFeed,
    ) -> Result<Self> {
        let (signed, _) = Envelope::open(PATCHES_DOMAIN, bytes, keys, revoked)?;
        let patches: Self =
            serde_json::from_str(&signed).context("Malformed signed update patches")?;
        ensure!(
            patches.feed == *feed,
            "The update patches belong to a different release"
        );
        patches.validate()?;
        Ok(patches)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.schema_version == 1, "Unsupported update patches");
        self.feed.validate()?;
        for patch in &self.patches {
            patch.from.validate()?;
            ensure!(
                patch.from.build < self.feed.release.build
                    && patch.asset.name == patch_name(&patch.from, &self.feed.release)
                    && (1..self.feed.asset.size).contains(&patch.asset.size)
                    && is_hex(&patch.asset.sha256, 64),
                "Invalid update patch"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn pair(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn keys() -> Keys {
        Keys {
            release: public_key(&pair(1)),
            recovery: public_key(&pair(2)),
        }
    }

    fn statement() -> Statement {
        Statement {
            schema_version: 1,
            issued: NOW,
            expires: NOW + VALIDITY,
            security_floor: 0,
            revoked_keys: Vec::new(),
            feed: crate::tests::feed(),
        }
    }

    fn refusal(bytes: &[u8], revoked: &[String], now: u64) -> String {
        format!(
            "{:#}",
            Statement::verify(bytes, &keys(), revoked, now).unwrap_err()
        )
    }

    #[test]
    fn either_pinned_key_is_enough_and_unknown_signatures_are_ignored() -> Result<()> {
        for signers in [vec![pair(1)], vec![pair(2)], vec![pair(9), pair(1)]] {
            let bytes = statement().sign(&signers)?;
            let read = Statement::verify(&bytes, &keys(), &[], NOW)?;
            assert_eq!(read.feed, statement().feed);
        }
        Ok(())
    }

    #[test]
    fn unsigned_foreign_altered_and_relabelled_statements_are_refused() -> Result<()> {
        let untrusted = "not signed by a trusted";
        assert!(refusal(&statement().sign(&[])?, &[], NOW).contains(untrusted));
        assert!(refusal(&statement().sign(&[pair(9)])?, &[], NOW).contains(untrusted));
        let good = statement().sign(&[pair(1)])?;
        let mut altered: Envelope = serde_json::from_slice(&good)?;
        altered.signed = altered.signed.replace("arm64.zip", "arm64.ZIP");
        assert!(refusal(&serde_json::to_vec(&altered)?, &[], NOW).contains(untrusted));
        // A foreign key's signature under a trusted key's name.
        let mut relabelled: Envelope = serde_json::from_slice(&statement().sign(&[pair(9)])?)?;
        relabelled.signatures[0].public_key = keys().release;
        assert!(refusal(&serde_json::to_vec(&relabelled)?, &[], NOW).contains(untrusted));
        // The plain feed must never pass as a signed one.
        let plain = serde_json::to_vec(&statement().feed)?;
        assert!(refusal(&plain, &[], NOW).contains("Malformed"));
        // The same text signed without the domain prefix.
        let mut bare: Envelope = serde_json::from_slice(&good)?;
        bare.signatures[0].signature = hex(pair(1).sign(bare.signed.as_bytes()).as_ref());
        assert!(refusal(&serde_json::to_vec(&bare)?, &[], NOW).contains(untrusted));
        Ok(())
    }

    #[test]
    fn expired_and_future_statements_are_refused() -> Result<()> {
        let bytes = statement().sign(&[pair(1)])?;
        assert!(Statement::verify(&bytes, &keys(), &[], NOW + VALIDITY - 1).is_ok());
        assert!(refusal(&bytes, &[], NOW + VALIDITY).contains("expired"));
        assert!(Statement::verify(&bytes, &keys(), &[], NOW - CLOCK_TOLERANCE).is_ok());
        assert!(refusal(&bytes, &[], NOW - CLOCK_TOLERANCE - 1).contains("in the future"));
        Ok(())
    }

    #[test]
    fn only_the_recovery_key_revokes_and_a_revoked_key_no_longer_counts() -> Result<()> {
        let mut revoking = statement();
        revoking.revoked_keys = vec![keys().release];
        assert!(refusal(&revoking.sign(&[pair(1)])?, &[], NOW).contains("Only the recovery key"));
        let read = Statement::verify(&revoking.sign(&[pair(2)])?, &keys(), &[], NOW)?;
        let revoked = read.revoked_keys;
        let stolen = statement().sign(&[pair(1)])?;
        assert!(refusal(&stolen, &revoked, NOW).contains("not signed by a trusted"));
        assert!(Statement::verify(&statement().sign(&[pair(2)])?, &keys(), &revoked, NOW).is_ok());
        revoking.revoked_keys = vec![keys().recovery];
        assert!(refusal(&revoking.sign(&[pair(2)])?, &[], NOW).contains("invalid key revocation"));
        Ok(())
    }

    #[test]
    fn a_patch_list_counts_only_for_its_own_release_and_signature() -> Result<()> {
        let feed = crate::tests::feed();
        let from = crate::tests::product(1);
        let patch = Patch {
            asset: Asset {
                name: patch_name(&from, &feed.release),
                size: 2,
                sha256: "b".repeat(64),
            },
            from,
        };
        let list = Patches::new(feed.clone(), vec![patch.clone()]);
        let good = list.sign(&[pair(1)])?;
        let refusal = |bytes: &[u8], revoked: &[String], feed: &UpdateFeed| {
            format!(
                "{:#}",
                Patches::verify(bytes, &keys(), revoked, feed).unwrap_err()
            )
        };
        assert_eq!(
            Patches::verify(&good, &keys(), &[], &feed)?.patches,
            std::slice::from_ref(&patch)
        );

        let untrusted = "not signed by a trusted";
        assert!(refusal(&list.sign(&[pair(9)])?, &[], &feed).contains(untrusted));
        assert!(refusal(&good, &[keys().release], &feed).contains(untrusted));
        // A signature for one kind of document never covers the other.
        assert!(refusal(&statement().sign(&[pair(1)])?, &[], &feed).contains(untrusted));
        assert!(
            format!(
                "{:#}",
                Statement::verify(&good, &keys(), &[], NOW).unwrap_err()
            )
            .contains(untrusted)
        );
        let mut other = feed.clone();
        other.asset.sha256 = "c".repeat(64);
        assert!(refusal(&good, &[], &other).contains("different release"));

        for change in [
            |patch: &mut Patch| patch.asset.name = "../other.patch".into(),
            |patch: &mut Patch| patch.asset.size = 3,
            |patch: &mut Patch| patch.asset.size = 0,
            |patch: &mut Patch| patch.from = crate::tests::product(2),
        ] {
            let mut bad = patch.clone();
            change(&mut bad);
            assert!(
                Patches::new(feed.clone(), vec![bad])
                    .sign(&[pair(1)])
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn the_source_policy_is_valid_and_partial_policies_are_not() {
        Policy::source().unwrap();
        let (release, recovery) = (keys().release, keys().recovery);
        let policy = |release: &str, recovery: &str, revoked: &str| {
            Policy::parse(&format!(
                r#"{{"schema_version":1,"release_key":{release},"recovery_key":{recovery},"security_floor":0,"revoked_keys":[{revoked}]}}"#
            ))
        };
        let quoted = |key: &str| format!("\"{key}\"");
        let (release, recovery) = (quoted(&release), quoted(&recovery));
        assert!(
            policy("null", "null", "")
                .unwrap()
                .keys()
                .unwrap()
                .is_none()
        );
        assert_eq!(
            policy(&release, &recovery, "").unwrap().keys().unwrap(),
            Some(keys())
        );
        assert!(policy(&release, "null", "").is_err());
        assert!(policy(&release, &release, "").is_err());
        assert!(policy("\"abc\"", &recovery, "").is_err());
        assert!(policy(&release, &recovery, &release).is_err());
    }
}
