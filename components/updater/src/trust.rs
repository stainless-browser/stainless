//! Decides which update feeds to believe. See docs/update-signing.md.

use crate::write_json;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use stainless_release::signing::{Keys, Patch, Patches, Policy, Statement};
use stainless_release::{FEED_NAME, SIGNED_FEED_NAME, UpdateFeed};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FILE_NAME: &str = "update-trust.json";

/// What signed feeds have taught this Mac. Values only ever increase.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Seen {
    schema_version: u32,
    build: u64,
    issued: u64,
    expires: u64,
    security_floor: u64,
    revoked_keys: Vec<String>,
}

pub struct Trust {
    keys: Option<Keys>,
    state: PathBuf,
}

impl Seen {
    fn load(state: &Path) -> Result<Self> {
        let path = state.join(FILE_NAME);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    schema_version: 1,
                    ..Self::default()
                });
            }
            Err(error) => return Err(error).context("Cannot read the update trust record"),
        };
        let seen: Self = serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "The update trust record is damaged. Install the newest Stainless by hand, then delete {}",
                path.display()
            )
        })?;
        ensure!(
            seen.schema_version == 1,
            "The update trust record has an unsupported version"
        );
        Ok(seen)
    }

    /// Refuses a genuine but older statement than one this Mac already accepted.
    fn advance(&self, statement: &Statement) -> Result<Self> {
        let build = statement.feed.release.build;
        // A stolen key could have recorded a huge build number to block the recovery release,
        // so the recovery key's first revocation of a key starts the record again.
        let recovering = statement
            .revoked_keys
            .iter()
            .any(|key| !self.revoked_keys.contains(key));
        let base = if recovering {
            Self::default()
        } else {
            self.clone()
        };
        ensure!(
            build >= base.build && statement.issued >= base.issued,
            "The source offers signed release information older than this Mac has already seen (build {build}, seen {})",
            base.build
        );
        let mut revoked_keys = self.revoked_keys.clone();
        for key in &statement.revoked_keys {
            if !revoked_keys.contains(key) {
                revoked_keys.push(key.clone());
            }
        }
        Ok(Self {
            schema_version: 1,
            build,
            issued: statement.issued,
            expires: statement.expires,
            security_floor: base.security_floor.max(statement.security_floor),
            revoked_keys,
        })
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("This Mac's clock is set before 1970")?
        .as_secs())
}

impl Trust {
    /// Uses the keys compiled into this updater.
    pub fn compiled_in(state: &Path) -> Result<Self> {
        Ok(Self::new(Policy::source()?.keys()?, state))
    }

    pub(crate) fn new(keys: Option<Keys>, state: &Path) -> Self {
        Self {
            keys,
            state: state.to_owned(),
        }
    }

    pub fn requires_signature(&self) -> bool {
        self.keys.is_some()
    }

    /// The only feed file this updater reads. With pinned keys there is no unsigned fallback.
    pub fn feed_name(&self) -> &'static str {
        if self.keys.is_some() {
            SIGNED_FEED_NAME
        } else {
            FEED_NAME
        }
    }

    /// Reads a downloaded feed file, and remembers it if it is signed.
    pub fn read(&self, bytes: &[u8]) -> Result<UpdateFeed> {
        let Some(keys) = &self.keys else {
            return serde_json::from_slice(bytes)
                .context("Malformed or incomplete update metadata");
        };
        let seen = Seen::load(&self.state)?;
        let statement = Statement::verify(bytes, keys, &seen.revoked_keys, now()?)?;
        let next = seen.advance(&statement)?;
        if next != seen {
            write_json(&self.state.join(FILE_NAME), &next)
                .context("Cannot save the update trust record")?;
        }
        Ok(statement.feed)
    }

    /// Reads the downloaded list of patches for the release that `feed` described. Updaters
    /// without pinned keys use only full packages.
    pub fn read_patches(&self, bytes: &[u8], feed: &UpdateFeed) -> Result<Vec<Patch>> {
        let Some(keys) = &self.keys else {
            return Ok(Vec::new());
        };
        let seen = Seen::load(&self.state)?;
        Ok(Patches::verify(bytes, keys, &seen.revoked_keys, feed)?.patches)
    }
}

/// Warns when `build` lacks a critical security fix that a signed feed has announced.
pub fn security_warning(state: &Path, build: u64) -> Option<String> {
    match Seen::load(state) {
        Ok(seen) if build < seen.security_floor => Some(format!(
            "WARNING: this version lacks critical security fixes. Avoid untrusted sites until you have updated to build {} or newer.",
            seen.security_floor
        )),
        Ok(_) => None,
        Err(error) => {
            eprintln!("Stainless updater: cannot check the security floor: {error:#}");
            None
        }
    }
}

/// Warns when no source has offered release information newer than an expired one.
pub fn freshness_warning(state: &Path) -> Option<String> {
    match (Seen::load(state), now()) {
        (Ok(seen), Ok(now)) if seen.expires != 0 && now >= seen.expires => Some(
            "The newest signed release information has expired, so new versions may be withheld from this Mac. Compare with the Stainless releases page."
                .into(),
        ),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("Stainless updater: cannot check release freshness: {error:#}");
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::tests::signed::{keys, now, pair, statement};
    use aws_lc_rs::signature::Ed25519KeyPair;

    fn read(state: &Path, statement: &Statement, signers: &[Ed25519KeyPair]) -> Result<UpdateFeed> {
        Trust::new(Some(keys()), state).read(&statement.sign(signers)?)
    }

    fn refusal(state: &Path, statement: &Statement, signer: u8) -> String {
        format!(
            "{:#}",
            read(state, statement, &[pair(signer)]).expect_err("The feed must be refused")
        )
    }

    #[test]
    fn an_older_signed_feed_is_refused_after_a_newer_one_was_seen() -> Result<()> {
        let state = tempfile::tempdir()?;
        let state = state.path();
        let newest = statement(3, now());
        read(state, &newest, &[pair(1)])?;
        read(state, &newest, &[pair(1)])?;
        for older in [statement(2, now()), statement(3, now() - 60)] {
            assert!(refusal(state, &older, 1).contains("older than this Mac has already seen"));
        }
        // A refused feed must not weaken the record.
        assert_eq!(Seen::load(state)?.build, 3);
        read(state, &statement(4, now()), &[pair(1)])?;
        Ok(())
    }

    #[test]
    fn the_recovery_key_ends_a_key_compromise() -> Result<()> {
        let state = tempfile::tempdir()?;
        let state = state.path();
        // A stolen release key tries to block every later release.
        read(state, &statement(u64::MAX, now()), &[pair(1)])?;
        let mut recovery = statement(2, now());
        recovery.revoked_keys = vec![keys().release];
        // This client does not know the replacement release key, 3.
        read(state, &recovery, &[pair(3), pair(2)])?;
        assert!(refusal(state, &statement(9, now()), 1).contains("not signed by a trusted"));
        // Repeating the revocation does not start the record again.
        read(state, &statement(5, now()), &[pair(2)])?;
        assert!(refusal(state, &recovery, 2).contains("older than this Mac"));
        Ok(())
    }

    #[test]
    fn a_damaged_trust_record_stops_updates_and_says_how_to_recover() -> Result<()> {
        let state = tempfile::tempdir()?;
        std::fs::write(state.path().join(FILE_NAME), "{")?;
        let message = refusal(state.path(), &statement(2, now()), 1);
        assert!(message.contains("is damaged") && message.contains("then delete"));
        Ok(())
    }

    #[test]
    fn warnings_follow_the_announced_security_floor_and_expiry() -> Result<()> {
        let state = tempfile::tempdir()?;
        let state = state.path();
        assert!(security_warning(state, 1).is_none() && freshness_warning(state).is_none());
        let mut critical = statement(2, now());
        critical.security_floor = 2;
        read(state, &critical, &[pair(1)])?;
        assert!(security_warning(state, 1).is_some_and(|text| text.contains("build 2")));
        assert!(security_warning(state, 2).is_none() && freshness_warning(state).is_none());
        // A later release that announces no floor does not lower it.
        read(state, &statement(3, now()), &[pair(1)])?;
        assert!(security_warning(state, 1).is_some());
        let mut seen = Seen::load(state)?;
        seen.expires = now();
        write_json(&state.join(FILE_NAME), &seen)?;
        assert!(freshness_warning(state).is_some());
        Ok(())
    }
}
