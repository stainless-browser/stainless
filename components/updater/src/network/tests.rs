use super::*;
use anyhow::bail;
use stainless_release::signing::Keys;
use stainless_release::{FEED_NAME, SIGNED_FEED_NAME, verify_asset};
use std::fs;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

struct TestServer {
    process: Child,
    directory: tempfile::TempDir,
    port: u16,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        match self.process.try_wait() {
            Ok(Some(_)) => {}
            Ok(None) => {
                if let Err(error) = self.process.kill() {
                    eprintln!("Cannot stop owned HTTPS update fixture: {error}");
                }
                if let Err(error) = self.process.wait() {
                    eprintln!("Cannot reap owned HTTPS update fixture: {error}");
                }
            }
            Err(error) => eprintln!("Cannot inspect owned HTTPS update fixture: {error}"),
        }
    }
}

type Files = Vec<(&'static str, Vec<u8>)>;

/// Made once per test binary, because creating them starts several processes.
fn certificates() -> Result<Files> {
    static FILES: std::sync::Mutex<Option<Files>> = std::sync::Mutex::new(None);
    let mut files = FILES.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(files) = files.as_ref() {
        return Ok(files.clone());
    }
    let directory = tempfile::tempdir()?;
    fs::write(
        directory.path().join("certificate.conf"),
        "[req]\nprompt=no\ndistinguished_name=subject\n\
         [subject]\nCN=Stainless synthetic update fixture\n\
         [ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n\
         [server]\nbasicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n\
         subjectAltName=DNS:api.github.com,DNS:github.com,\
         DNS:release-assets.githubusercontent.com,DNS:mirror.example,DNS:backup.example\n",
    )?;
    for args in [
        vec![
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            "certificate.conf",
            "-extensions",
            "ca",
            "-keyout",
            "ca-key.pem",
            "-out",
            "ca.pem",
        ],
        vec![
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-config",
            "certificate.conf",
            "-keyout",
            "server-key.pem",
            "-out",
            "server.csr",
        ],
        vec![
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca-key.pem",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "certificate.conf",
            "-extensions",
            "server",
            "-out",
            "server.pem",
        ],
    ] {
        let _exclusive = crate::no_other_process_starts();
        let output = Command::new("/usr/bin/openssl")
            .args(args)
            .current_dir(directory.path())
            .output()?;
        ensure!(
            output.status.success(),
            "Cannot generate synthetic HTTPS certificates: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let created = ["ca.pem", "server.pem", "server-key.pem"]
        .into_iter()
        .map(|name| Ok((name, fs::read(directory.path().join(name))?)))
        .collect::<Result<Files>>()?;
    *files = Some(created.clone());
    Ok(created)
}

impl TestServer {
    fn start(scenario: &str) -> Result<Self> {
        Self::start_with_mirror(scenario, "healthy")
    }

    fn start_with_mirror(scenario: &str, mirror: &str) -> Result<Self> {
        Self::start_with(scenario, &["--mirror".as_ref(), mirror.as_ref()])
    }

    fn start_with(scenario: &str, arguments: &[&std::ffi::OsStr]) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        for (name, bytes) in certificates()? {
            fs::write(directory.path().join(name), bytes)?;
        }
        let log = File::create(directory.path().join("server.log"))?;
        let exclusive = crate::no_other_process_starts();
        let process = Command::new("/usr/bin/python3")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/github_https.py"))
            .arg("--scenario")
            .arg(scenario)
            .args(arguments)
            .current_dir(directory.path())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()?;
        drop(exclusive);
        let mut server = Self {
            process,
            directory,
            port: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = server.process.try_wait()? {
                bail!("HTTPS fixture exited ({status}): {}", server.log()?);
            }
            let ready = server.directory.path().join("port");
            if ready.is_file() {
                server.port = fs::read_to_string(ready)?.parse()?;
                TcpStream::connect(("127.0.0.1", server.port))?;
                return Ok(server);
            }
            ensure!(
                Instant::now() < deadline,
                "HTTPS fixture did not become ready: {}",
                server.log()?
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn log(&self) -> Result<String> {
        Ok(fs::read_to_string(
            self.directory.path().join("server.log"),
        )?)
    }

    fn client(&self, trust_fixture: bool) -> Result<PreviewClient> {
        self.client_with(trust_fixture, Some("synthetic-update-authorization"))
    }

    fn client_with(&self, trust_fixture: bool, token: Option<&str>) -> Result<PreviewClient> {
        self.client_trusting(None, trust_fixture, token)
    }

    fn client_trusting(
        &self,
        keys: Option<Keys>,
        trust_fixture: bool,
        token: Option<&str>,
    ) -> Result<PreviewClient> {
        let build = |redirects| -> Result<Client> {
            let mut builder = PreviewClient::client_builder()
                .redirect(redirects)
                .proxy(reqwest::Proxy::https(format!(
                    "http://127.0.0.1:{}",
                    self.port
                ))?)
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(10));
            if trust_fixture {
                builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&fs::read(
                    self.directory.path().join("ca.pem"),
                )?)?);
            }
            Ok(builder.build()?)
        };
        Ok(PreviewClient {
            client: build(PreviewClient::github_redirects())?,
            mirror_client: build(PreviewClient::mirror_redirects())?,
            token: token.map(|value| Zeroizing::new(value.into())),
            trust: Trust::new(keys, self.directory.path()),
        })
    }
}

fn download_package(client: &PreviewClient, asset: &ReleaseAsset, path: &Path) -> Result<()> {
    save(client.get(&asset.url, true)?, asset.size, path)
}

/// An installed version without an app that a patch could use.
fn installed(product: &Product) -> Installed<'_> {
    Installed {
        product,
        app: Path::new("/nonexistent/Stainless.app"),
        os_version: "26.6",
        staged: None,
    }
}

impl Payload {
    pub(crate) fn package(&self) -> &Path {
        match self {
            Self::Package(path) => path,
            _ => panic!("Expected the full package, not {self:?}"),
        }
    }
}

fn current() -> Product {
    Product {
        version: "0.1.0-preview.1".parse().unwrap(),
        build: 1,
        channel: "preview".into(),
        profile_schema: 1,
    }
}

#[test]
fn discovers_and_downloads_over_validated_https_without_forwarding_credentials() -> Result<()> {
    for scenario in ["download", "redirect"] {
        let server = TestServer::start(scenario)?;
        let client = server.client(true)?;
        let Found { feed, asset, .. } = client
            .discover(&current(), "26.6")?
            .context("Synthetic newer preview was not discovered")?;
        assert_eq!(feed.release.build, 2);
        let download = server.directory.path().join("update.zip");
        download_package(&client, &asset, &download)?;
        verify_asset(&download, &feed.asset)?;
        assert_eq!(fs::read(download)?, b"abc");
        assert!(client.discover(&feed.release, "26.6")?.is_none());
    }
    Ok(())
}

#[test]
fn versions_between_the_installed_and_the_newest_one_are_skipped() -> Result<()> {
    for token in [None, Some("synthetic-update-authorization")] {
        let server = TestServer::start("skips_versions")?;
        let found = server
            .client_with(true, token)?
            .discover(&current(), "26.6")?
            .context("The newest preview was not discovered")?;
        assert_eq!(found.feed.release.build, 10);
    }
    Ok(())
}

#[test]
fn public_releases_update_anonymously_without_sending_credentials() -> Result<()> {
    let server = TestServer::start("public_only")?;
    let client = server.client_with(true, None)?;
    let Found { feed, asset, .. } = client
        .discover(&current(), "26.6")?
        .context("Synthetic public preview was not discovered anonymously")?;
    let download = server.directory.path().join("update.zip");
    download_package(&client, &asset, &download)?;
    verify_asset(&download, &feed.asset)?;
    let error = server
        .client(true)?
        .discover(&current(), "26.6")
        .unwrap_err();
    assert!(format!("{error:#}").contains("HTTP 400"));
    Ok(())
}

#[test]
fn anonymous_checks_use_the_release_feed_not_the_exhausted_api() -> Result<()> {
    let server = TestServer::start("api_rate_limited")?;
    let client = server.client_with(true, None)?;
    let Found { feed, asset, .. } = client
        .discover(&current(), "26.6")?
        .context("Anonymous check did not find the newest preview in the release feed")?;
    assert_eq!(feed.release.build, 2);
    assert_eq!(asset.url.host_str(), Some("github.com"));
    let download = server.directory.path().join("update.zip");
    download_package(&client, &asset, &download)?;
    verify_asset(&download, &feed.asset)?;
    assert!(client.discover(&feed.release, "26.6")?.is_none());
    let message = format!(
        "{:#}",
        server
            .client(true)?
            .discover(&current(), "26.6")
            .unwrap_err()
    );
    assert!(message.contains("limit for this token"), "{message}");

    let server = TestServer::start("bad_atom")?;
    let message = format!(
        "{:#}",
        server
            .client_with(true, None)?
            .discover(&current(), "26.6")
            .unwrap_err()
    );
    assert!(message.contains("Malformed or incomplete"), "{message}");
    Ok(())
}

#[test]
fn anonymous_denials_and_rate_limits_explain_the_optional_token() -> Result<()> {
    for (scenario, token, expected) in [
        (
            "private_repo",
            None,
            "private fork needs an optional read-only GitHub token",
        ),
        ("rate_limited", None, "limiting anonymous requests"),
        (
            "rate_limited",
            Some("synthetic-update-authorization"),
            "limit for this token",
        ),
        (
            "denied_401",
            Some("synthetic-update-authorization"),
            "or remove it to check anonymously",
        ),
    ] {
        let server = TestServer::start(scenario)?;
        let message = format!(
            "{:#}",
            server
                .client_with(true, token)?
                .discover(&current(), "26.6")
                .unwrap_err()
        );
        assert!(message.contains(expected), "{scenario}: {message}");
        assert!(
            message.contains("browsing is unaffected"),
            "{scenario}: {message}"
        );
    }
    let server = TestServer::start("private_repo")?;
    assert!(server.client(true)?.discover(&current(), "26.6")?.is_some());
    Ok(())
}

#[test]
fn failed_checks_are_errors_not_no_update_responses() -> Result<()> {
    for (scenario, expected) in [
        ("offline", "HTTPS request failed"),
        ("foreign_repository_redirect", "HTTPS request failed"),
        ("denied_401", "HTTP 401"),
        ("denied_403", "HTTP 403"),
        ("bad_json", "Malformed or incomplete"),
        ("bad_feed", "Malformed or incomplete"),
        ("wrong_target", "Wrong update target"),
        ("wrong_schema", "Profile schema migration"),
        ("stale_build", "Stale update or downgrade"),
        ("metadata_over_limit", "exceeds the size limit"),
    ] {
        let server = TestServer::start(scenario)?;
        let error = server
            .client(true)?
            .discover(&current(), "26.6")
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains(expected), "{scenario}: {message}");
        assert!(!message.contains("synthetic-update-authorization"));
        assert!(!server.directory.path().join("update.zip").exists());
    }
    Ok(())
}

#[test]
fn metadata_at_the_limit_is_accepted_but_an_untrusted_certificate_is_not() -> Result<()> {
    let server = TestServer::start("metadata_at_limit")?;
    assert!(server.client(true)?.discover(&current(), "26.6")?.is_some());
    let error = server
        .client(false)?
        .discover(&current(), "26.6")
        .unwrap_err();
    assert!(format!("{error:#}").contains("HTTPS request failed"));
    Ok(())
}

#[test]
fn interrupted_or_oversized_downloads_and_untrusted_redirects_fail() -> Result<()> {
    for (scenario, expected) in [
        ("truncated", "download interrupted"),
        ("oversized", "exceeded the declared size"),
        ("untrusted_redirect", "HTTPS request failed"),
        ("downgrade_redirect", "HTTPS request failed"),
        ("excessive_redirects", "HTTPS request failed"),
    ] {
        let server = TestServer::start(scenario)?;
        let client = server.client(true)?;
        let Found { asset, .. } = client
            .discover(&current(), "26.6")?
            .context("Missing synthetic release")?;
        let download = server.directory.path().join("update.zip");
        let message = format!(
            "{:#}",
            download_package(&client, &asset, &download).unwrap_err()
        );
        assert!(message.contains(expected), "{scenario}: {message}");
        if download.exists() {
            assert!(download.metadata()?.len() <= asset.size + 1);
        }
    }
    Ok(())
}

#[test]
fn downloaded_bad_hash_is_rejected_without_changing_the_app_or_profile() -> Result<()> {
    let server = TestServer::start("bad_hash")?;
    let client = server.client(true)?;
    let Found { feed, asset, .. } = client
        .discover(&current(), "26.6")?
        .context("Missing synthetic release")?;
    let root = server.directory.path();
    let locations = crate::Locations {
        app: root.join("Stainless.app"),
        profile: root.join("synthetic-profile"),
        state: root.join("state"),
    };
    for path in [&locations.app, &locations.profile, &locations.state] {
        fs::create_dir(path)?;
    }
    fs::write(locations.app.join("sentinel"), b"synthetic installed app")?;
    fs::write(locations.profile.join("Bookmarks"), b"synthetic bookmarks")?;
    let download = root.join("update.zip");
    download_package(&client, &asset, &download)?;
    let error = crate::install::stage(&locations, &feed, &Payload::Package(download)).unwrap_err();
    assert!(format!("{error:#}").contains("SHA-256 mismatch"));
    assert_eq!(
        fs::read(locations.app.join("sentinel"))?,
        b"synthetic installed app"
    );
    assert_eq!(
        fs::read(locations.profile.join("Bookmarks"))?,
        b"synthetic bookmarks"
    );
    assert!(!locations.state.join("ready.json").exists());
    Ok(())
}

fn mirrors() -> Vec<Mirror> {
    [
        "https://mirror.example/stainless/",
        "https://backup.example/stainless/",
    ]
    .map(|url| Mirror::parse(url).unwrap())
    .to_vec()
}

fn check(server: &TestServer, token: Option<&str>, mirrors: &[Mirror]) -> Result<Check> {
    server.client_with(true, token)?.check(
        &installed(&current()),
        mirrors,
        server.directory.path(),
        |_| Ok(()),
    )
}

fn requested(server: &TestServer, host: &str) -> bool {
    fs::read_to_string(server.directory.path().join("requests.log"))
        .unwrap_or_default()
        .lines()
        .any(|line| line.starts_with(host))
}

#[test]
fn mirrors_are_not_contacted_while_github_works() -> Result<()> {
    let server = TestServer::start("public_only")?;
    let result = check(&server, None, &mirrors())?;
    let update = result.update.context("Missing GitHub update")?;
    assert!(update.mirror.is_none() && result.failures.is_empty());
    assert_eq!(fs::read(update.payload.package())?, b"abc");
    let newest = update.feed.release;
    let result = server.client_with(true, None)?.check(
        &installed(&newest),
        &mirrors(),
        server.directory.path(),
        |_| Ok(()),
    )?;
    assert!(result.update.is_none() && result.failures.is_empty());
    assert!(!requested(&server, "mirror.example") && !requested(&server, "backup.example"));
    Ok(())
}

#[test]
fn a_mirror_updates_when_github_is_down_and_never_gets_the_token() -> Result<()> {
    for mirror in ["healthy", "same_origin_redirect"] {
        let server = TestServer::start_with_mirror("offline", mirror)?;
        // The fixture refuses a mirror request that carries any credential.
        let result = check(&server, Some("synthetic-update-authorization"), &mirrors())?;
        let update = result.update.context("Missing mirror update")?;
        assert_eq!(update.mirror.as_ref(), mirrors().first());
        assert_eq!(fs::read(update.payload.package())?, b"abc");
        assert_eq!(result.failures.len(), 1);
        assert!(result.failures[0].starts_with("GitHub: "));
        assert!(!requested(&server, "backup.example"));
    }
    Ok(())
}

#[test]
fn a_failing_mirror_is_reported_and_the_next_one_is_tried() -> Result<()> {
    for (scenario, expected) in [
        ("down", "HTTP 503"),
        ("stale", "out of date"),
        ("wrong_target", "Wrong update target"),
        ("bad_payload", "SHA-256 mismatch"),
        ("foreign_redirect", "HTTPS request failed"),
    ] {
        let server = TestServer::start_with_mirror("offline", scenario)?;
        let result = check(&server, None, &mirrors())?;
        assert!(
            result.failures[1].starts_with("https://mirror.example/stainless/: ")
                && result.failures[1].contains(expected),
            "{scenario}: {:?}",
            result.failures
        );
        let update = result.update.context("Missing backup update")?;
        assert_eq!(update.mirror.as_ref(), mirrors().last());

        let server = TestServer::start_with_mirror("offline", scenario)?;
        let message = format!("{:#}", check(&server, None, &mirrors()[..1]).unwrap_err());
        assert!(
            message.contains("GitHub: ") && message.contains(expected),
            "{scenario}: {message}"
        );
        assert!(!requested(&server, "backup.example"), "{scenario}");
    }
    Ok(())
}

#[test]
fn a_mirror_without_a_newer_preview_still_reports_the_github_failure() -> Result<()> {
    let server = TestServer::start_with_mirror("offline", "current")?;
    let result = check(&server, None, &mirrors())?;
    assert!(result.update.is_none());
    assert_eq!(result.failures.len(), 1);
    Ok(())
}

#[test]
fn a_mirror_cannot_replace_the_release_that_github_announced() -> Result<()> {
    let token = Some("synthetic-update-authorization");
    let server = TestServer::start_with_mirror("truncated", "healthy")?;
    let update = check(&server, token, &mirrors())?
        .update
        .context("Mirror did not supply the announced payload")?;
    assert_eq!(update.mirror.as_ref(), mirrors().first());

    // Its own feed matches its payload, so only GitHub's hash can reveal the change.
    let server = TestServer::start_with_mirror("truncated", "replaced")?;
    let message = format!("{:#}", check(&server, token, &mirrors()[..1]).unwrap_err());
    assert!(message.contains("SHA-256 mismatch"), "{message}");
    Ok(())
}

#[test]
fn a_rolled_back_build_is_refused_from_every_source() -> Result<()> {
    for scenario in ["public_only", "offline"] {
        let server = TestServer::start(scenario)?;
        let error = server
            .client_with(true, None)?
            .check(
                &installed(&current()),
                &mirrors(),
                server.directory.path(),
                |build| bail!("Build {build} was rolled back"),
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("Build 2 was rolled back"));
        assert!(!server.directory.path().join("mirror-0.zip").exists());
    }
    Ok(())
}

pub(crate) mod signed;

/// Everything but the certificate authority, the unreachable GitHub and the health signal is real.
#[test]
#[cfg(target_os = "macos")]
#[ignore = "Requires an actual older app and an actual newer release package"]
fn real_app_updates_from_a_mirror_while_github_is_unreachable() -> Result<()> {
    let input = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .with_context(|| format!("Set {name}"))
    };
    let previous = input("STAINLESS_TEST_PREVIOUS_APP")?;
    let package = input("STAINLESS_TEST_PACKAGE_DIR")?;
    let feed: UpdateFeed = serde_json::from_slice(&fs::read(package.join(FEED_NAME))?)?;

    // Lay the mirror out as docs/update-mirrors.md describes.
    let directory = tempfile::tempdir()?;
    let mirror = directory.path().join("mirror");
    let release = mirror.join(&feed.release_tag);
    fs::create_dir_all(&release)?;
    // Synthetic keys: published packages are signed with keys that no test may use.
    let statement = signed::statement_for(&feed, signed::now());
    fs::write(
        mirror.join(SIGNED_FEED_NAME),
        statement.sign(&[signed::pair(1)])?,
    )?;
    fs::copy(
        package.join(&feed.asset.name),
        release.join(&feed.asset.name),
    )?;

    // Patches from `update-patches`, if the package has them.
    let mut patches = Vec::new();
    for entry in fs::read_dir(&package)? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "patch")
        {
            let from = patch::open(&path)?.1.from;
            let name = stainless_release::signing::patch_name(&from, &feed.release);
            fs::copy(&path, release.join(&name))?;
            let asset = stainless_release::Asset {
                name,
                size: path.metadata()?.len(),
                sha256: stainless_release::sha256(&path)?,
            };
            patches.push(stainless_release::signing::Patch { from, asset });
        }
    }
    if !patches.is_empty() {
        let patches = stainless_release::signing::Patches::new(feed.clone(), patches.clone());
        fs::write(
            release.join(PATCHES_NAME),
            patches.sign(&[signed::pair(1)])?,
        )?;
    }

    let applications = directory.path().join("Applications");
    let locations = crate::Locations {
        app: applications.join("Stainless.app"),
        profile: directory.path().join("synthetic-profile"),
        state: directory.path().join("state"),
    };
    for path in [&applications, &locations.profile, &locations.state] {
        fs::create_dir(path)?;
    }
    // A clone, so the given app is only read.
    let status = Command::new("/bin/cp")
        .arg("-Rc")
        .args([&previous, &locations.app])
        .status()?;
    ensure!(status.success(), "Cannot clone the older app");
    let installed = crate::bundle::product(&locations.app)?;
    crate::bundle::validate(&locations.app, &installed)?;
    fs::write(locations.profile.join("Bookmarks"), b"synthetic bookmarks")?;

    let server =
        TestServer::start_with("offline", &["--mirror-root".as_ref(), mirror.as_os_str()])?;
    let os_version = crate::install::os_version()?;
    let check = |installed: &Product, name: &str| {
        let download = directory.path().join(name);
        fs::create_dir(&download)?;
        let client = server.client_trusting(Some(signed::keys()), true, None)?;
        client.check(
            &Installed {
                product: installed,
                app: &locations.app,
                os_version: &os_version,
                staged: None,
            },
            &mirrors()[..1],
            &download,
            |build| crate::install::reject_failed_build(&locations, build),
        )
    };
    let result = check(&installed, "download")?;
    ensure!(result.failures.len() == 1, "{:?}", result.failures);
    let update = result.update.context("The mirror offered no update")?;
    ensure!(
        update.mirror.as_ref() == mirrors().first(),
        "The update did not come from the mirror"
    );
    let has_patch = patches.iter().any(|patch| patch.from == installed);
    ensure!(
        matches!(update.payload, Payload::Patched(..)) == has_patch,
        "Unexpected payload: {:?}",
        update.payload
    );
    let status = crate::install::stage(&locations, &update.feed, &update.payload)?;
    println!("{}", status.message);
    ensure!(crate::install::staged(&locations).as_ref() == Some(&feed));
    ensure!(crate::install::install(&locations)?.state == "awaiting_launch");
    crate::bundle::validate(&locations.app, &feed.release)?;
    ensure!(fs::read(locations.profile.join("Bookmarks"))? == b"synthetic bookmarks");

    fs::create_dir(locations.state.join("health"))?;
    fs::write(
        locations
            .state
            .join("health")
            .join(feed.release.build.to_string()),
        b"ready\n",
    )?;
    ensure!(crate::install::reconcile(&locations, true)?.state == "healthy");
    let result = check(&feed.release, "second-download")?;
    ensure!(result.update.is_none(), "The updated app updated again");
    println!(
        "Updated {} to {} from a signed mirror only",
        installed.version, feed.release.version
    );
    Ok(())
}
