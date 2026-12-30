use super::*;
use crate::patch::tests::{Sample, sample};
use aws_lc_rs::signature::Ed25519KeyPair;
use stainless_release::Asset;
use stainless_release::signing::{Patch, Patches, Statement, VALIDITY, patch_name, public_key};
use std::time::{SystemTime, UNIX_EPOCH};

const TOKEN: Option<&str> = Some("synthetic-update-authorization");

// Synthetic keys: 1 is the pinned release key, 2 the pinned recovery key.
pub(crate) fn pair(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

pub(crate) fn keys() -> Keys {
    Keys {
        release: public_key(&pair(1)),
        recovery: public_key(&pair(2)),
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A statement for the fixture's release, whose payload is `abc`.
pub(crate) fn statement(build: u64, issued: u64) -> Statement {
    let version = format!("0.1.0-preview.{build}");
    let feed = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "product": "stainless",
        "release_tag": format!("stainless-preview-v{version}"),
        "release": {
            "version": version, "build": build, "channel": "preview", "profile_schema": 1
        },
        "os": "macos",
        "arch": "arm64",
        "minimum_macos": "13.0",
        "chromium_revision": "a".repeat(40),
        "chromium_version": "156.0.8000.1",
        "asset": {
            "name": format!("Stainless-{version}-macos-arm64.zip"),
            "size": 3,
            "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        }
    }))
    .unwrap();
    statement_for(&feed, issued)
}

pub(crate) fn statement_for(feed: &UpdateFeed, issued: u64) -> Statement {
    serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "issued": issued,
        "expires": issued + VALIDITY,
        "security_floor": 0,
        "revoked_keys": [],
        "feed": feed
    }))
    .unwrap()
}

fn serve(server: &TestServer, statement: &Statement, signers: &[Ed25519KeyPair]) -> Result<()> {
    fs::write(
        server.directory.path().join("signed.json"),
        statement.sign(signers)?,
    )?;
    Ok(())
}

struct Installable {
    payload: Vec<u8>,
    from_mirror: bool,
}

/// Every check starts without a trust record.
fn check_with(
    server: &TestServer,
    keys: Option<Keys>,
    token: Option<&str>,
) -> Result<Option<Installable>> {
    let record = server.directory.path().join("update-trust.json");
    if record.exists() {
        fs::remove_file(&record)?;
    }
    let download = tempfile::tempdir()?;
    let result = server.client_trusting(keys, true, token)?.check(
        &installed(&current()),
        &mirrors()[..1],
        download.path(),
        |_| Ok(()),
    );
    if result.is_err() {
        let payloads = fs::read_dir(download.path())?.count();
        ensure!(payloads <= 1, "A refused update left {payloads} payloads");
    }
    result?
        .update
        .map(|update| {
            Ok(Installable {
                payload: fs::read(update.payload.package())?,
                from_mirror: update.mirror.is_some(),
            })
        })
        .transpose()
}

fn refusal(server: &TestServer, token: Option<&str>) -> String {
    match check_with(server, Some(keys()), token) {
        Ok(_) => panic!("The update must be refused"),
        Err(error) => format!("{error:#}"),
    }
}

#[test]
fn only_a_valid_signature_updates_from_any_source() -> Result<()> {
    for (scenario, token) in [("healthy", TOKEN), ("public_only", None), ("offline", None)] {
        let server = TestServer::start(scenario)?;
        let requested_payload = || {
            fs::read_to_string(server.directory.path().join("requests.log"))
                .unwrap()
                .lines()
                .any(|line| line.ends_with(".zip") || line.ends_with("/assets/2"))
        };
        // The release has only the unsigned feed.
        let message = refusal(&server, token);
        let expected = match scenario {
            "healthy" => "missing its update feed",
            "public_only" => "no signed update feed",
            _ => "The mirror returned HTTP 404",
        };
        assert!(message.contains(expected), "{scenario}: {message}");
        for (issued, signer, expected) in [
            (now(), 9, "not signed by a trusted"),
            (now() - VALIDITY, 1, "expired"),
        ] {
            serve(&server, &statement(2, issued), &[pair(signer)])?;
            let message = refusal(&server, token);
            assert!(message.contains(expected), "{scenario}: {message}");
        }
        assert!(!requested_payload(), "{scenario} downloaded a payload");

        serve(&server, &statement(2, now()), &[pair(1)])?;
        let update = check_with(&server, Some(keys()), token)?.context("No signed update")?;
        assert_eq!(update.payload, b"abc");
        assert_eq!(update.from_mirror, scenario == "offline");
        assert!(requested_payload());

        // Previews without pinned keys must still reach the first signed release.
        assert!(check_with(&server, None, token)?.is_some(), "{scenario}");
    }
    Ok(())
}

#[test]
fn a_mirror_cannot_offer_a_changed_build_while_github_is_down() -> Result<()> {
    // Its unsigned feed matches its changed payload: only the signature reveals the change.
    let server = TestServer::start_with_mirror("offline", "replaced")?;
    let changed = check_with(&server, None, None)?.context("Expected the changed build")?;
    assert_eq!(changed.payload, b"abd");
    serve(&server, &statement(2, now()), &[pair(1)])?;
    let message = refusal(&server, None);
    assert!(message.contains("SHA-256 mismatch"), "{message}");
    Ok(())
}

/// Publishes a patch from build 1 beside the fixture's signed release.
fn publish_patch(server: &TestServer, sample: &Sample, signer: u8) -> Result<UpdateFeed> {
    let mut statement = statement(2, now());
    // A patch must be smaller than the full package.
    statement.feed.asset.size = 1_000_000;
    serve(server, &statement, &[pair(1)])?;
    let files = server.directory.path().join("files");
    fs::create_dir_all(&files)?;
    let name = patch_name(&sample.from, &sample.to);
    let path = files.join(&name);
    fs::copy(&sample.patch, &path)?;
    let patch = Patch {
        from: sample.from.clone(),
        asset: Asset {
            name,
            size: path.metadata()?.len(),
            sha256: stainless_release::sha256(&path)?,
        },
    };
    let patches = Patches::new(statement.feed.clone(), vec![patch]);
    fs::write(files.join(PATCHES_NAME), patches.sign(&[pair(signer)])?)?;
    Ok(statement.feed)
}

#[test]
fn a_patch_replaces_the_full_download_from_any_source() -> Result<()> {
    let sample = sample()?;
    for (scenario, token) in [("healthy", TOKEN), ("public_only", None), ("offline", None)] {
        let server = TestServer::start(scenario)?;
        let feed = publish_patch(&server, &sample, 1)?;
        let check = |staged: Option<&UpdateFeed>, directory: &Path| {
            server.client_trusting(Some(keys()), true, token)?.check(
                &Installed {
                    product: &sample.from,
                    app: &sample.installed,
                    os_version: "26.6",
                    staged,
                },
                &mirrors()[..1],
                directory,
                |_| Ok(()),
            )
        };
        let directory = tempfile::tempdir()?;
        let update = check(None, directory.path())?.update.context("No update")?;
        assert_eq!(update.mirror.is_some(), scenario == "offline");
        let Payload::Patched(folder, _) = &update.payload else {
            panic!(
                "{scenario}: expected a patched app, not {:?}",
                update.payload
            );
        };
        assert_eq!(
            crate::bundle::product(&folder.join("Stainless.app"))?,
            sample.to
        );
        let log = || fs::read_to_string(server.directory.path().join("requests.log"));
        assert!(!log()?.contains(".zip") && !log()?.contains("/assets/2\n"));

        // Once it is staged, later checks download nothing.
        let patches = log()?.matches(".patch").count();
        let update = check(Some(&feed), directory.path())?.update.unwrap();
        assert!(matches!(update.payload, Payload::Staged));
        assert_eq!(log()?.matches(".patch").count(), patches);
    }
    Ok(())
}

#[test]
fn an_unusable_patch_falls_back_to_the_full_package() -> Result<()> {
    let sample = sample()?;
    for problem in ["signature", "content", "installed app", "other version"] {
        let server = TestServer::start("public_only")?;
        let signer = if problem == "signature" { 9 } else { 1 };
        publish_patch(&server, &sample, signer)?;
        let mut from = sample.from.clone();
        let mut app = sample.installed.clone();
        let copy = tempfile::tempdir()?;
        match problem {
            "content" => {
                let name = patch_name(&sample.from, &sample.to);
                fs::write(server.directory.path().join("files").join(name), b"changed")?;
            }
            "installed app" => {
                app = copy.path().join("Stainless.app");
                crate::bundle::copy_tree(&sample.installed, &app)?;
                fs::write(app.join("Contents/unchanged"), b"modified by the user")?;
            }
            "other version" => from.version = "0.0.9-preview.1".parse()?,
            _ => {}
        }
        let directory = tempfile::tempdir()?;
        let message = format!(
            "{:#}",
            server
                .client_trusting(Some(keys()), true, None)?
                .check(
                    &Installed {
                        product: &from,
                        app: &app,
                        os_version: "26.6",
                        staged: None,
                    },
                    &[],
                    directory.path(),
                    |_| Ok(()),
                )
                .unwrap_err()
        );
        // The fixture's package has 3 bytes, not the announced 1,000,000.
        assert!(message.contains("truncated"), "{problem}: {message}");
        assert!(requested(&server, "release-assets.githubusercontent.com"));
    }
    Ok(())
}
