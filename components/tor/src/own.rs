//! Tor as a program of our own: starts it, and follows it through its control socket.
//! <https://spec.torproject.org/control-spec/>

use crate::bridges::{Access, Bridges};
use crate::{Address, sandbox};
use anyhow::{Context, Result, bail, ensure};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::{Instant, sleep, timeout};

/// The first argument of the helper when it is to become Tor, after it went into the sandbox.
pub const BECOME: &str = "--become-tor";
/// The last argument then, if the input has bridges.
const CONFIGURED: &str = "--configured";
const START_TIMEOUT: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_millis(20);
const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Event {
    /// How far the connection to the Tor network is. At 100, sites can be opened.
    Network { percent: u8 },
    /// The Tor network advises against this version.
    UnsafeVersion,
}

/// Tor ends when this is dropped, and also when this process is killed.
pub struct OwnTor {
    control: BufReader<UnixStream>,
    waiting: Option<Event>,
    percent: Option<u8>,
    /// Only this user can open it, so no other user of the Mac can use or control this Tor. Paths of
    /// sockets have to be short, which the folder with the data may not be.
    sockets: TempDir,
}

impl OwnTor {
    /// `data` is where Tor remembers its first relay, which can be a bridge. It writes no sites there.
    pub async fn start(program: &Path, data: &Path, bridges: Option<&Bridges>) -> Result<Self> {
        ensure!(
            program.is_absolute() && data.is_absolute(),
            "The paths of Tor are not complete"
        );
        let configuration = bridges.map(Bridges::configure).transpose()?;
        let access = configuration
            .as_ref()
            .map_or(Access::Relays, |(_, access)| *access);
        // The sandbox compares real paths.
        let program = program.canonicalize().context("Tor is missing")?;
        let data = data
            .canonicalize()
            .context("The folder of Tor is missing")?;
        let sockets = tempfile::Builder::new()
            .prefix("stainless-tor-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)
            .context("Tor gets no folder for its sockets")?;
        let mut child = Command::new(std::env::current_exe()?)
            .arg(BECOME)
            .args([program.as_path(), data.as_path(), sockets.path()])
            .arg(access.name())
            .args(configuration.as_ref().map(|_| CONFIGURED))
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .context("Tor did not start")?;
        // Other users of the Mac can see the arguments of a program, but not this. It fits in the
        // pipe, and Tor reads to its end.
        let mut input = child.stdin.take().context("Tor takes no configuration")?;
        if let Some((text, _)) = &configuration {
            // If Tor has ended, the next step says so.
            let _ = input.write_all(text.as_bytes());
        }
        drop(input);
        let control = match timeout(START_TIMEOUT, control(&mut child, sockets.path())).await {
            Ok(Ok(control)) => control,
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return match result {
                    Ok(Err(error)) => Err(error),
                    _ => bail!("Tor did not start in time"),
                };
            }
        };
        Ok(Self {
            control,
            waiting: None,
            percent: None,
            sockets,
        })
    }

    pub fn address(&self) -> Address {
        Address::Socket(socks_socket(self.sockets.path()))
    }

    /// Fails once Tor has ended.
    pub async fn next(&mut self) -> Result<Event> {
        loop {
            if let Some(event) = self.waiting.take() {
                return Ok(event);
            }
            let line = read_line(&mut self.control).await?;
            self.waiting = event(&line);
            let Some(Event::Network { percent }) = self.waiting else {
                continue;
            };
            // Tor repeats it with each attempt to connect.
            if self.percent.replace(percent) == Some(percent) {
                self.waiting = None;
            } else if percent == 100 {
                // Tor knows it from the network.
                send(&mut self.control, "GETINFO status/version/current").await?;
            }
        }
    }
}

/// Does not return, except with the reason why it could not.
pub fn become_tor(arguments: &[OsString]) -> anyhow::Error {
    let [program, data, sockets, access, configured @ ..] = arguments else {
        return anyhow::anyhow!("Tor needs three paths and an access");
    };
    let Some(access) = access.to_str().and_then(Access::from_name) else {
        return anyhow::anyhow!("Tor got an unknown access");
    };
    let is_configured = configured.first().is_some_and(|word| word == CONFIGURED);
    let [program, data, sockets] = [program, data, sockets].map(Path::new);
    if let Err(error) = sandbox::enter_for_tor(program, data, sockets, access) {
        return anyhow::Error::new(error).context("The sandbox of Tor did not start");
    }
    let Some(folder) = program.parent() else {
        return anyhow::anyhow!("Tor has no folder");
    };
    let owner = std::os::unix::process::parent_id();
    let error = Command::new(program)
        .args(options(data, sockets, owner, is_configured))
        .current_dir(folder)
        .exec();
    anyhow::Error::new(error).context("Tor did not start")
}

/// Nothing comes from a configuration file. Only bridges come from the input. The log goes to the
/// browser's, without names of sites. With bridges there is none, because it has them in it.
fn options(data: &Path, sockets: &Path, owner: u32, is_configured: bool) -> Vec<OsString> {
    let socket = |path: PathBuf| {
        let mut option = OsString::from("unix:");
        option.push(path);
        option
    };
    let mut options: Vec<OsString> = [
        "-f",
        if is_configured { "-" } else { "/dev/null" },
        "--defaults-torrc",
        "/dev/null",
        "--ignore-missing-torrc",
    ]
    .map(Into::into)
    .into();
    for (name, value) in [
        ("SocksPort", socket(socks_socket(sockets))),
        ("ControlPort", socket(control_socket(sockets))),
        ("CookieAuthentication", "1".into()),
        ("CookieAuthFile", cookie(sockets).into()),
        ("DataDirectory", data.into()),
        (
            "Log",
            if is_configured {
                "err file /dev/null"
            } else {
                "warn stderr"
            }
            .into(),
        ),
        ("SafeLogging", "1".into()),
        ("ClientOnly", "1".into()),
        ("AvoidDiskWrites", "1".into()),
        ("DormantCanceledByStartup", "1".into()),
        ("__OwningControllerProcess", owner.to_string().into()),
    ] {
        options.push(name.into());
        options.push(value);
    }
    options
}

fn socks_socket(sockets: &Path) -> PathBuf {
    sockets.join("socks")
}

fn control_socket(sockets: &Path) -> PathBuf {
    sockets.join("control")
}

fn cookie(sockets: &Path) -> PathBuf {
    sockets.join("cookie")
}

async fn control(child: &mut Child, sockets: &Path) -> Result<BufReader<UnixStream>> {
    let started = Instant::now();
    let control = loop {
        if let Some(status) = child.try_wait()? {
            bail!("Tor ended right after its start: {status}");
        }
        if let Ok(control) = UnixStream::connect(control_socket(sockets)).await {
            break control;
        }
        ensure!(started.elapsed() < START_TIMEOUT, "Tor does not answer");
        sleep(RETRY).await;
    };
    let mut control = BufReader::new(control);
    let password = std::fs::read(cookie(sockets)).context("Tor left no password")?;
    let password = password.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    });
    for command in [
        &format!("AUTHENTICATE {password}"),
        // Tor ends with this connection.
        "TAKEOWNERSHIP",
        "SETEVENTS STATUS_CLIENT STATUS_GENERAL",
    ] {
        send(&mut control, command).await?;
        loop {
            let answer = read_line(&mut control).await?;
            if answer.starts_with("650") {
                continue;
            }
            ensure!(answer == "250 OK", "Tor refused to be followed");
            break;
        }
    }
    send(&mut control, "GETINFO status/bootstrap-phase").await?;
    Ok(control)
}

async fn send(control: &mut BufReader<UnixStream>, command: &str) -> Result<()> {
    control
        .write_all(format!("{command}\r\n").as_bytes())
        .await
        .context("Tor has ended")
}

/// May be dropped and called again only while nothing of a line was read, as at its start.
async fn read_line(control: &mut BufReader<UnixStream>) -> Result<String> {
    let mut line = Vec::new();
    loop {
        let read = control.fill_buf().await.context("Tor has ended")?;
        ensure!(!read.is_empty(), "Tor has ended");
        let end = read.iter().position(|byte| *byte == b'\n');
        line.extend_from_slice(&read[..end.unwrap_or(read.len())]);
        let used = end.map_or(read.len(), |end| end + 1);
        control.consume(used);
        ensure!(line.len() <= MAX_LINE, "Tor sent a line that is too long");
        if end.is_some() {
            return Ok(String::from_utf8_lossy(&line).trim_end().to_owned());
        }
    }
}

fn event(line: &str) -> Option<Event> {
    if let Some(version) = line.strip_prefix("250-status/version/current=") {
        return ["old", "obsolete", "unrecommended"]
            .contains(&version)
            .then_some(Event::UnsafeVersion);
    }
    let value = |name: &str| {
        line.split(' ')
            .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
    };
    if line.contains(" BOOTSTRAP ") {
        let percent = value("PROGRESS")?.parse().ok()?;
        return (percent <= 100).then_some(Event::Network { percent });
    }
    (line.contains(" DANGEROUS_VERSION ") && value("REASON") != Some("NEW"))
        .then_some(Event::UnsafeVersion)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_tor_reports() {
        for (line, expected) in [
            (
                "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=5 TAG=conn SUMMARY=\"Connecting to a relay\"",
                Some(Event::Network { percent: 5 }),
            ),
            (
                "650 STATUS_CLIENT WARN BOOTSTRAP PROGRESS=14 TAG=handshake WARNING=\"No route\" REASON=NOROUTE",
                Some(Event::Network { percent: 14 }),
            ),
            (
                "650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"",
                Some(Event::Network { percent: 100 }),
            ),
            ("650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=101", None),
            ("650 STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED", None),
            ("250-status/version/current=recommended", None),
            (
                "250-status/version/current=obsolete",
                Some(Event::UnsafeVersion),
            ),
            (
                "650 STATUS_GENERAL WARN DANGEROUS_VERSION CURRENT=0.0.1 REASON=OBSOLETE RECOMMENDED=\"0.0.2\"",
                Some(Event::UnsafeVersion),
            ),
            (
                "650 STATUS_GENERAL NOTICE DANGEROUS_VERSION CURRENT=9.0 REASON=NEW RECOMMENDED=\"0.0.2\"",
                None,
            ),
            ("250 OK", None),
        ] {
            assert_eq!(event(line), expected, "{line}");
        }
    }
}
