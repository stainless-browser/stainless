//! Reads and adds items in the login Keychain through Apple's `security` tool. Each Stainless
//! build has a new ad-hoc signature, so an item owned by Stainless itself would ask for
//! permission after every update.

use crate::crypto::Secret;
use anyhow::{Context, Result, bail, ensure};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const TOOL: &str = "/usr/bin/security";
const SERVICE: &str = "Stainless Audit Log";
/// What the tool returns when the item or the Keychain itself does not exist.
const NOT_FOUND: i32 = 44;
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Keychain {
    path: PathBuf,
    service: &'static str,
    timeout: Duration,
}

impl Keychain {
    /// The path is explicit so that a test with its own home folder never reaches the user's.
    pub fn login(home: &Path) -> Self {
        Self::for_service(home, SERVICE, TIMEOUT)
    }

    /// Items of another service. The timeout covers the time to answer macOS's question.
    pub fn for_service(home: &Path, service: &'static str, timeout: Duration) -> Self {
        Self {
            path: home.join("Library/Keychains/login.keychain-db"),
            service,
            timeout,
        }
    }

    fn find(&self, account: &str, options: &[&str]) -> Result<Option<Output>> {
        let output = run(
            Command::new(TOOL)
                .args(["find-generic-password", "-s", self.service, "-a", account])
                .args(options)
                .arg(&self.path),
            "",
            self.timeout,
        )?;
        if output.status.code() == Some(NOT_FOUND) {
            return Ok(None);
        }
        ensure!(
            output.status.success(),
            "Cannot read \"{}\" from the Keychain: {}",
            self.service,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(Some(output))
    }

    /// Does not ask for permission, because it does not read the item's secret.
    pub fn contains(&self, account: &str) -> Result<bool> {
        Ok(self.find(account, &[])?.is_some())
    }

    pub fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>> {
        let Some(output) = self.find(account, &["-w"])? else {
            return Ok(None);
        };
        let text = Zeroizing::new(output.stdout);
        Ok(Some(Zeroizing::new(
            std::str::from_utf8(&text)?.trim().to_owned(),
        )))
    }

    /// Adds an item that only `trusted` may read without a question, or nobody if it is empty.
    /// An existing item stays as it is.
    pub fn add(&self, account: &str, secret: &str, trusted: &str) -> Result<()> {
        let path = self.path.to_str().context("Unsupported Keychain path")?;
        ensure!(self.path.is_file(), "There is no login Keychain");
        ensure!(
            [self.service, account, secret, trusted, path]
                .iter()
                .all(|text| !text.contains(['"', '\\', '\n'])),
            "Unsupported text in a Keychain item"
        );
        // Through standard input, because every process can read another one's arguments.
        let command = Zeroizing::new(format!(
            "add-generic-password -s \"{}\" -a \"{account}\" -w \"{secret}\" -T \"{trusted}\" \"{path}\"\n",
            self.service
        ));
        run(Command::new(TOOL).arg("-i"), &command, self.timeout)?;
        // The tool reports success for its commands' failures too.
        ensure!(
            self.contains(account)?,
            "The Keychain did not save \"{}\"",
            self.service
        );
        Ok(())
    }

    pub fn load(&self, scope: &str) -> Result<Option<Secret>> {
        self.read(scope)?
            .map(|text| Secret::from_hex(&text).context("The audit key in the Keychain is damaged"))
            .transpose()
    }

    pub fn load_or_create(&self, scope: &str) -> Result<Secret> {
        if let Some(secret) = self.load(scope)? {
            return Ok(secret);
        }
        self.add(scope, &Secret::generate()?.hex(), TOOL)
            .context("Cannot keep the audit key in the Keychain")?;
        // Another process may have been first. Its secret is the one that counts.
        self.load(scope)?
            .context("The Keychain did not save the audit key")
    }
}

/// Runs the tool, but not forever: it may wait for a Keychain password nobody types.
fn run(command: &mut Command, input: &str, timeout: Duration) -> Result<Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot start the Keychain tool")?;
    child
        .stdin
        .take()
        .context("The Keychain tool has no input")?
        .write_all(input.as_bytes())?;
    let started = Instant::now();
    // The tool writes one short line, so it cannot block on a full pipe.
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > timeout {
            child.kill()?;
            child.wait()?;
            bail!("The Keychain did not answer. Is it locked?");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut output = Output {
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut output.stdout)?;
    }
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut output.stderr)?;
    }
    Ok(output)
}

/// A Keychain file inside a test's home folder. `HOME` is replaced so that the tool also keeps
/// its own settings there.
#[cfg(any(test, feature = "testing"))]
pub struct TestKeychain {
    home: PathBuf,
}

#[cfg(any(test, feature = "testing"))]
impl TestKeychain {
    pub fn new(home: &Path) -> Self {
        for folder in ["Library/Keychains", "Library/Preferences"] {
            std::fs::create_dir_all(home.join(folder)).expect("the test's home is writable");
        }
        let keychain = Self { home: home.into() };
        keychain.security(&["create-keychain", "-p", "synthetic"]);
        keychain
    }

    fn security(&self, arguments: &[&str]) {
        let status = Command::new(TOOL)
            .args(arguments)
            .arg(Keychain::login(&self.home).path)
            .env("HOME", &self.home)
            .status()
            .expect("the Keychain tool starts");
        assert!(status.success(), "security {arguments:?} failed");
    }
}

#[cfg(any(test, feature = "testing"))]
impl Drop for TestKeychain {
    fn drop(&mut self) {
        self.security(&["delete-keychain"]);
    }
}
