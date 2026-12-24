//! Keeps a store's secret in the login Keychain through Apple's `security` tool. Each Stainless
//! build has a new ad-hoc signature, so an item owned by Stainless itself would ask for
//! permission after every update.

use crate::crypto::Secret;
use anyhow::{Context, Result, bail, ensure};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const TOOL: &str = "/usr/bin/security";
const SERVICE: &str = "Stainless Audit Log";
/// What the tool returns when the item or the Keychain itself does not exist.
const NOT_FOUND: i32 = 44;
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Keychain {
    path: PathBuf,
}

impl Keychain {
    /// The path is explicit so that a test with its own home folder never reaches the user's.
    pub fn login(home: &Path) -> Self {
        Self {
            path: home.join("Library/Keychains/login.keychain-db"),
        }
    }

    pub fn load(&self, scope: &str) -> Result<Option<Secret>> {
        let output = run(
            Command::new(TOOL)
                .args(["find-generic-password", "-s", SERVICE, "-a", scope, "-w"])
                .arg(&self.path),
            "",
        )?;
        if output.status.code() == Some(NOT_FOUND) {
            return Ok(None);
        }
        let text = Zeroizing::new(output.stdout);
        ensure!(
            output.status.success(),
            "Cannot read the audit key from the Keychain: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Secret::from_hex(std::str::from_utf8(&text)?.trim())
            .context("The audit key in the Keychain is damaged")
            .map(Some)
    }

    pub fn load_or_create(&self, scope: &str) -> Result<Secret> {
        if let Some(secret) = self.load(scope)? {
            return Ok(secret);
        }
        let path = self.path.to_str().context("Unsupported Keychain path")?;
        ensure!(
            self.path.is_file() && !path.contains(['"', '\\', '\n']),
            "There is no login Keychain to keep the audit key in"
        );
        let secret = Secret::generate()?;
        // Through standard input, because every process can read another one's arguments.
        let command = Zeroizing::new(format!(
            "add-generic-password -s \"{SERVICE}\" -a \"{scope}\" -w {} -T {TOOL} \"{path}\"\n",
            secret.hex().as_str()
        ));
        run(Command::new(TOOL).arg("-i"), &command)?;
        // Another process may have been first. Its secret is the one that counts.
        self.load(scope)?
            .context("The Keychain did not save the audit key")
    }
}

/// Runs the tool, but not forever: it may wait for a Keychain password nobody types.
fn run(command: &mut Command, input: &str) -> Result<Output> {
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
        if started.elapsed() > TIMEOUT {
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

/// `HOME` is replaced so that the tool also keeps its own settings in the test's folder.
#[cfg(test)]
fn test_tool(home: &Path, arguments: &[&str]) -> Result<()> {
    let status = Command::new(TOOL)
        .args(arguments)
        .env("HOME", home)
        .status()?;
    ensure!(status.success(), "security {arguments:?} failed");
    Ok(())
}

#[cfg(test)]
pub(crate) fn create_for_test(home: &Path) -> Result<String> {
    let path = Keychain::login(home).path;
    std::fs::create_dir_all(path.parent().context("No folder")?)?;
    std::fs::create_dir_all(home.join("Library/Preferences"))?;
    let path = path.to_str().context("Unsupported path")?.to_owned();
    test_tool(home, &["create-keychain", "-p", "synthetic", &path])?;
    Ok(path)
}

#[cfg(test)]
pub(crate) fn delete_for_test(home: &Path, path: &str) -> Result<()> {
    test_tool(home, &["delete-keychain", path])
}
