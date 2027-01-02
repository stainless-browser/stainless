mod always_incognito;
mod clean_search;
mod import_preview;
mod macros;
mod page_keys;
mod relay;
mod saved_history;
mod secret_fields;
mod site_separation;
mod spaces;
mod vpn;

use crate::{Workspace, output, run};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Method, blocking::Client};
use serde_json::{Value, json};
use stainless_sync::{Change, GroupKeys, Role};
use stainless_sync_client::{Device, Folder, Server};
use stainless_sync_server::Store;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Synthetic host on the seeded threat list, resolved to the loopback fixture.
const THREAT_TEST_HOST: &str = "threat-test.example.com";
/// EasyList turns its general hiding rules off for 127.0.0.1 and localhost.
const BLOCKER_TEST_HOST: &str = "blocker-test.example.com";
/// First byte of a TLS connection.
const TLS_HANDSHAKE: u8 = 0x16;

/// A harmless script that the smoke downloads but never runs.
const HELD_DOWNLOAD: &str = "#!/bin/sh\nexit 0\n";

/// A name that nothing on this Mac can look up.
const PROXY_ONLY_HOST: &str = "proxy-only.example.com";

/// Stops a smoke helper and every process it started. Wrappers such as depot_tools'
/// `python-bin/python3` run their interpreter as a child rather than exec'ing it, so killing
/// only the direct child would leave the real helper running.
struct ProcessGuard(Child);
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let mut targets = descendants(self.0.id());
        let running = match self.0.try_wait() {
            Ok(status) => status.is_none(),
            Err(error) => {
                eprintln!("Cannot inspect smoke helper: {error}");
                false
            }
        };
        if running {
            targets.push(self.0.id());
        }
        if !targets.is_empty() {
            // Already-exited descendants make kill report failure; only a failed launch matters.
            if let Err(error) = Command::new("/bin/kill")
                .arg("-KILL")
                .args(targets.iter().map(u32::to_string))
                .stderr(Stdio::null())
                .status()
            {
                eprintln!("Cannot stop smoke helper {}: {error}", self.0.id());
            }
        }
        if running && let Err(error) = self.0.wait() {
            eprintln!("Cannot reap smoke helper: {error}");
        }
    }
}

fn descendants(root: u32) -> Vec<u32> {
    let listing = match Command::new("/bin/ps")
        .args(["-A", "-o", "pid=", "-o", "ppid="])
        .output()
    {
        Ok(listing) if listing.status.success() => listing.stdout,
        _ => {
            eprintln!("Cannot list the processes started by smoke helper {root}");
            return Vec::new();
        }
    };
    let pairs: Vec<(u32, u32)> = String::from_utf8_lossy(&listing)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
        })
        .collect();
    let mut found = vec![root];
    let mut index = 0;
    while index < found.len() {
        let parent = found[index];
        let children: Vec<u32> = pairs
            .iter()
            .filter(|(pid, ppid)| *ppid == parent && !found.contains(pid))
            .map(|(pid, _)| *pid)
            .collect();
        found.extend(children);
        index += 1;
    }
    found.remove(0);
    found
}

const SEARXNG_CONFIG: &str =
    r#"{"instance_name":"Synthetic search","version":"1","engines":[{"name":"alpha"}]}"#;
const SEARXNG_RESULTS: &str = r#"{"results":[{"url":"https://one.example/","title":"Synthetic result","engines":["alpha"]}],"unresponsive_engines":[["beta","timeout"]]}"#;

struct Fixture {
    address: std::net::SocketAddr,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<()>>>,
    extension_startups: Arc<AtomicUsize>,
}

impl Fixture {
    fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        let extension_startups = Arc::new(AtomicUsize::new(0));
        let startups = extension_startups.clone();
        let thread = std::thread::spawn(move || {
            let mut workers = Vec::new();
            for connection in listener.incoming() {
                let stream = connection?;
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let startups = startups.clone();
                workers.push(std::thread::spawn(move || -> Result<()> {
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut reader = BufReader::new(stream);
                match reader.fill_buf() {
                    Ok([]) => return Ok(()),
                    // The browser tries HTTPS first. Answer in plain text, as an HTTP-only site does.
                    Ok([TLS_HANDSHAKE, ..]) => {
                        reader.get_mut().write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
                        return Ok(());
                    }
                    Ok(_) => {}
                    Err(error) if matches!(error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Ok(()),
                    Err(error) => return Err(error.into()),
                }
                let mut request = String::new();
                reader.read_line(&mut request)?;
                let mut header_bytes = request.len();
                loop {
                    let mut line = String::new();
                    let count = reader.read_line(&mut line)?;
                    header_bytes += count;
                    ensure!(header_bytes <= 16 * 1024, "Fixture request headers exceed limit");
                    if count == 0 || line == "\r\n" { break; }
                }
                let path = request.split_whitespace().nth(1).unwrap_or("/");
                if path == "/extension-background" {
                    startups.fetch_add(1, Ordering::AcqRel);
                }
                let status = match path {
                    "/searxng/search?format=json" => "400 Bad Request",
                    "/searxng-html/search?format=json" => "403 Forbidden",
                    _ => "200 OK",
                };
                let (body, content_type, extra) = if path.ends_with("/config") && path.starts_with("/searxng") {
                    (SEARXNG_CONFIG, "application/json", "")
                } else if path == "/api/v1/identity" {
                    (r#"{"app":"yt-tv","version":"9.8.7"}"#, "application/json", "")
                } else if path.starts_with("/searxng/search?safesearch=2&engines=alpha%2Cmissing&q=") {
                    (SEARXNG_RESULTS, "application/json", "")
                } else if path.starts_with("/search?q=results") {
                    (clean_search::RESULTS, "text/html; charset=utf-8", "")
                } else if path == "/search?q=unknown" {
                    (clean_search::UNKNOWN, "text/html; charset=utf-8", "")
                } else if path == "/secret-fields" {
                    (secret_fields::PAGE, "text/html; charset=utf-8", "")
                } else if path == "/download" {
                    (
                        "synthetic Stainless download\n",
                        "application/octet-stream",
                        "Content-Disposition: attachment; filename=\"fixture.txt\"\r\n",
                    )
                } else if path == "/script" {
                    (
                        HELD_DOWNLOAD,
                        "application/octet-stream",
                        "Content-Disposition: attachment; filename=\"fixture.command\"\r\n",
                    )
                } else {
                    (
                        "<!doctype html><title>Stainless synthetic fixture</title><p id=\"fixture\">synthetic browsing fixture</p><a id=\"download\" href=\"/download\">Download</a>",
                        "text/html; charset=utf-8",
                        "",
                    )
                };
                write!(
                    reader.get_mut(),
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )?;
                Ok(())
                }));
            }
            for worker in workers {
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("Fixture worker panicked"))??;
            }
            Ok(())
        });
        Ok(Self {
            address,
            stopping,
            thread: Some(thread),
            extension_startups,
        })
    }
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    fn shutdown(&mut self) -> Result<()> {
        if self.thread.is_none() {
            return Ok(());
        }
        self.stopping.store(true, Ordering::Release);
        TcpStream::connect_timeout(&self.address, Duration::from_secs(1))?;
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("Smoke fixture thread panicked"))??;
        }
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            eprintln!("Smoke fixture shutdown failed: {error:#}");
        }
    }
}

/// A SOCKS server like the one of Tor. It knows one onion address, which is the fixture.
const ONION_HOST: &str = "synthetic.onion";
/// Does not exist. Asked for without Tor, so that the log has a lookup of a name to find.
const DIRECT_HOST: &str = "synthetic-search.invalid";

struct Driver {
    client: Client,
    endpoint: String,
    log: PathBuf,
    _process: ProcessGuard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowserMode {
    Standard,
    InheritedIncognito,
    ManagedIncognito,
    ManagedGuest,
    /// With the address of a Tor, or with the one of the app.
    Relay(Option<std::net::SocketAddr>),
    ManagedStandard,
    ManagedSafeMode,
    /// With a name for the first window.
    Space(&'static str),
}

struct Session<'a> {
    driver: &'a Driver,
    id: String,
    browser_pid: u32,
    closed: bool,
}

impl std::ops::Deref for Session<'_> {
    type Target = str;
    fn deref(&self) -> &str {
        &self.id
    }
}

impl Session<'_> {
    fn close(mut self) -> Result<()> {
        self.driver.stop_session(&self.id)?;
        self.closed = true;
        Ok(())
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if !self.closed
            && let Err(error) = self.driver.stop_session(&self.id)
        {
            eprintln!("Cannot close the owned synthetic browser session: {error:#}");
        }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        match self._process.0.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(error) => {
                eprintln!("Cannot inspect the owned ChromeDriver before shutdown: {error}");
                return;
            }
        }
        let response = self
            .client
            .get(format!("{}/shutdown", self.endpoint))
            .timeout(Duration::from_secs(2))
            .send();
        match response {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => eprintln!("ChromeDriver shutdown returned HTTP {}", response.status()),
            Err(error) => eprintln!("Cannot request owned ChromeDriver shutdown: {error}"),
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match self._process.0.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(error) => {
                    eprintln!("Cannot await ChromeDriver shutdown: {error}");
                    return;
                }
            }
        }
        eprintln!(
            "ChromeDriver did not exit gracefully; terminating only its owned child process."
        );
    }
}

impl Driver {
    fn start(workspace: &Workspace, log: &Path) -> Result<Self> {
        Self::start_with(workspace, log, |_, _| {})
    }

    /// `prepare` gets the command and the empty home folder.
    fn start_with(
        workspace: &Workspace,
        log: &Path,
        prepare: impl FnOnce(&mut Command, &Path),
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        let home = log
            .parent()
            .context("Missing synthetic driver directory")?
            .join("home");
        fs::create_dir(&home)?;
        let file = File::create(log)?;
        let mut command = Command::new(workspace.output().join("chromedriver"));
        prepare(&mut command, &home);
        let process = command
            .env("HOME", home)
            .env_remove("GOOGLE_API_KEY")
            .env_remove("GOOGLE_DEFAULT_CLIENT_ID")
            .env_remove("GOOGLE_DEFAULT_CLIENT_SECRET")
            .arg(format!("--port={port}"))
            .arg("--allowed-ips=127.0.0.1")
            .arg("--verbose")
            .stdout(Stdio::from(file.try_clone()?))
            .stderr(Stdio::from(file))
            .spawn()
            .context(
                "Build the matching Chromium chromedriver target before browser smoke checks",
            )?;
        let driver = Self {
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(60))
                .build()?,
            endpoint: format!("http://127.0.0.1:{port}"),
            log: log.to_path_buf(),
            _process: ProcessGuard(process),
        };
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            if driver
                .client
                .get(format!("{}/status", driver.endpoint))
                .send()
                .is_ok_and(|response| response.status().is_success())
            {
                return Ok(driver);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        anyhow::bail!(
            "ChromeDriver did not become ready; inspect {}",
            log.display()
        )
    }

    fn request(&self, method: reqwest::Method, path: &str, body: Value) -> Result<Value> {
        let response = self
            .client
            .request(method, format!("{}{path}", self.endpoint))
            .json(&body)
            .send()?;
        let status = response.status();
        let result: Value = response.json()?;
        ensure!(
            status.is_success(),
            "Browser smoke command {path} failed: {result}"
        );
        Ok(result["value"].clone())
    }

    fn post(&self, session: &str, path: &str, body: Value) -> Result<Value> {
        self.request(
            reqwest::Method::POST,
            &format!("/session/{session}{path}"),
            body,
        )
    }

    fn start_session(
        &self,
        app: &Path,
        profile: &Path,
        downloads: &Path,
        mode: BrowserMode,
    ) -> Result<Session<'_>> {
        self.start_session_with_extension(app, profile, downloads, mode, None)
    }

    fn start_session_with_extension(
        &self,
        app: &Path,
        profile: &Path,
        downloads: &Path,
        mode: BrowserMode,
        extension: Option<&Path>,
    ) -> Result<Session<'_>> {
        let mut args = vec![
            "--headless=new".to_string(),
            "--use-mock-keychain".into(),
            "--lang=en-US".into(),
            "--window-size=1200,900".into(),
            format!(
                "--log-net-log={}",
                profile.with_extension("netlog.json").display()
            ),
            format!("--user-data-dir={}", profile.display()),
            format!(
                "--host-resolver-rules=MAP {THREAT_TEST_HOST} 127.0.0.1, MAP *.{THREAT_TEST_HOST} 127.0.0.1, MAP {BLOCKER_TEST_HOST} 127.0.0.1, MAP {} 127.0.0.1, MAP www.youtube.com ~NOTFOUND",
                clean_search::HOST
            ),
        ];
        if matches!(
            mode,
            BrowserMode::InheritedIncognito
                | BrowserMode::ManagedIncognito
                | BrowserMode::ManagedGuest
                | BrowserMode::Relay(_)
        ) {
            args.push("--incognito".into());
        }
        if matches!(
            mode,
            BrowserMode::ManagedIncognito | BrowserMode::ManagedGuest | BrowserMode::Relay(_)
        ) {
            args.extend([
                format!(
                    "--stainless-managed-mode={}",
                    match mode {
                        BrowserMode::ManagedGuest => "guest",
                        BrowserMode::Relay(_) => "relay",
                        _ => "incognito",
                    }
                ),
                "--disable-extensions".into(),
                "--no-first-run".into(),
            ]);
        }
        if let BrowserMode::Relay(Some(tor)) = mode {
            args.push(format!("--stainless-relay-tor={tor}"));
        }
        if matches!(
            mode,
            BrowserMode::ManagedStandard | BrowserMode::ManagedSafeMode
        ) {
            args.push("--stainless-managed-mode=standard".into());
            // Replay Chromium's explicit restart request, including in Safe Mode.
            args.push("--restore-last-session".into());
        }
        if let BrowserMode::Space(name) = mode {
            args.push(format!("--window-name={name}"));
        }
        if mode == BrowserMode::ManagedSafeMode {
            args.push("--stainless-startup-safe-mode".into());
        }
        let mut preferences = json!({
            "download.default_directory": downloads,
            "download.prompt_for_download": false,
            "incognito.mode_availability": 0,
            "credentials_enable_service": true
        });
        if let Some(extension) = extension {
            args.push(format!("--load-extension={}", extension.display()));
            preferences["profile.name"] = json!("Synthetic startup identity");
        }
        let response = self
            .request(
                reqwest::Method::POST,
                "/session",
                json!({
                    "capabilities": { "alwaysMatch": {
                        "browserName": "chrome",
                        // Tor gets names, and no certificate is for them.
                        "acceptInsecureCerts": matches!(mode, BrowserMode::Relay(_)),
                        "goog:loggingPrefs": { "browser": "WARNING" },
                        "goog:chromeOptions": {
                            "binary": app.join("Contents/MacOS/Stainless"),
                            "args": args,
                            "excludeSwitches": [
                                "disable-background-networking",
                                "disable-client-side-phishing-detection",
                                "disable-default-apps",
                                "disable-sync",
                                "disable-features",
                                "disable-extensions",
                                "no-first-run"
                            ],
                            "prefs": preferences
                        }
                    }}
                }),
            )
            .with_context(|| {
                let diagnostics = match fs::read_to_string(&self.log) {
                    Ok(log) => {
                        let mut start = log.len().saturating_sub(16 * 1024);
                        while !log.is_char_boundary(start) {
                            start += 1;
                        }
                        log[start..].to_string()
                    }
                    Err(error) => format!("Cannot read owned ChromeDriver diagnostics: {error}"),
                };
                format!("Cannot start owned synthetic {mode:?} browser.\n{diagnostics}")
            })?;
        let id = response["sessionId"]
            .as_str()
            .map(str::to_owned)
            .context("ChromeDriver returned no session ID")?;
        let browser_pid = response["capabilities"]["goog:processID"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0);
        let Some(browser_pid) = browser_pid else {
            self.stop_session(&id)?;
            anyhow::bail!("ChromeDriver returned no owned browser PID");
        };
        Ok(Session {
            driver: self,
            id,
            browser_pid,
            closed: false,
        })
    }

    fn stop_session(&self, session: &str) -> Result<()> {
        self.request(
            reqwest::Method::DELETE,
            &format!("/session/{session}"),
            json!({}),
        )?;
        Ok(())
    }
}

fn google_service_requests(log: &Value) -> Result<Vec<String>> {
    let events = log["events"]
        .as_array()
        .context("NetLog has no event array")?;
    ensure!(!events.is_empty(), "NetLog recorded no events");
    let mut requests = Vec::new();
    for event in events {
        let Some(raw) = event["params"]["url"].as_str() else {
            continue;
        };
        let url = reqwest::Url::parse(raw).context("NetLog contains an invalid request URL")?;
        let Some(host) = url.host_str() else {
            continue;
        };
        if [
            "google.com",
            "dns.google",
            "googleapis.com",
            "googleusercontent.com",
            "gstatic.com",
            "gvt1.com",
            "gvt2.com",
            "ggpht.com",
            "googlevideo.com",
            "googlesource.com",
            "doubleclick.net",
            "googlesyndication.com",
            "google-analytics.com",
            "googletagmanager.com",
            "googletagservices.com",
            "chromeenterprise.google",
        ]
        .iter()
        .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
        {
            requests.push(raw.to_owned());
        }
    }
    Ok(requests)
}

fn read_network_log(profile: &Path) -> Result<Value> {
    let path = profile.with_extension("netlog.json");
    Ok(serde_json::from_slice(
        &fs::read(&path).context("Browser did not write its diagnostic NetLog")?,
    )?)
}

fn check_network_log(profile: &Path) -> Result<()> {
    let log = read_network_log(profile)?;
    let requests = google_service_requests(&log)?;
    ensure!(
        requests.is_empty(),
        "Built-in Google requests remain: {requests:?}"
    );
    let pwned = requests_to_host(&log, "api.pwnedpasswords.com")?;
    ensure!(
        pwned.is_empty(),
        "Opt-in password breach checks ran by default: {pwned:?}"
    );
    Ok(())
}

/// For the session of `check_search`.
fn check_tor_lookups(profile: &Path) -> Result<()> {
    let log = read_network_log(profile)?;
    let looked_up = looked_up_names(&log)?;
    ensure!(
        looked_up.iter().any(|name| name.contains(DIRECT_HOST)),
        "NetLog does not show a lookup that the browser did: {looked_up:?}"
    );
    let leaked: Vec<_> = looked_up
        .iter()
        .filter(|name| name.contains(ONION_HOST) || name.contains("wikipedia.org"))
        .collect();
    ensure!(
        leaked.is_empty(),
        "Searches through Tor also looked up names directly: {leaked:?}"
    );
    Ok(())
}

/// The names that the browser looked up itself. Requests to its resolver do not count: the network
/// quality estimator asks only the cache about each host.
fn looked_up_names(log: &Value) -> Result<Vec<String>> {
    let lookup = &log["constants"]["logEventTypes"]["HOST_RESOLVER_MANAGER_JOB"];
    ensure!(lookup.is_number(), "NetLog does not know name lookups");
    Ok(log["events"]
        .as_array()
        .context("NetLog has no event array")?
        .iter()
        .filter(|event| event["type"] == *lookup)
        .filter_map(|event| event["params"]["host"].as_str().map(str::to_owned))
        .collect())
}

fn requests_to_host(log: &Value, expected: &str) -> Result<Vec<String>> {
    let events = log["events"]
        .as_array()
        .context("NetLog has no event array")?;
    let mut requests = Vec::new();
    for event in events {
        let Some(raw) = event["params"]["url"].as_str() else {
            continue;
        };
        let url = reqwest::Url::parse(raw).context("NetLog contains an invalid request URL")?;
        if url.host_str() == Some(expected) {
            requests.push(raw.to_owned());
        }
    }
    Ok(requests)
}

/// Seeds a fresh synthetic HaGeZi cache listing only the loopback test host, so
/// the browser does not download that provider's real list during the smoke.
/// The address-bar search engine the settings page shows as in use. No search is sent.
fn default_search_engine(driver: &Driver, session: &str) -> Result<String> {
    driver.post(session, "/url", json!({"url": "chrome://settings/search"}))?;
    let result = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
                const done = arguments[arguments.length - 1];
                const deadline = Date.now() + 15000;
                function roots(root) {
                    return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
                }
                function check() {
                    const name = roots(document).map(r => r.querySelector('.search-engine-name')).find(Boolean)?.textContent.trim();
                    if (name) {
                        done({name});
                    } else if (Date.now() > deadline) {
                        done({error: 'Search settings did not show the engine in use'});
                    } else {
                        setTimeout(check, 100);
                    }
                }
                check();
            "#,
            "args": []
        }),
    )?;
    result["name"]
        .as_str()
        .map(str::to_owned)
        .with_context(|| format!("Cannot read the default search engine: {result}"))
}

/// Opens a second browser window on `url`, checks it loaded beside the existing tabs, and
/// closes it again, leaving the window that was current before as the current one.
fn check_second_window(driver: &Driver, session: &str, url: &str) -> Result<()> {
    let original = driver.request(
        reqwest::Method::GET,
        &format!("/session/{session}/window"),
        json!({}),
    )?;
    let before = driver.request(
        reqwest::Method::GET,
        &format!("/session/{session}/window/handles"),
        json!({}),
    )?;
    let window = driver.post(session, "/window/new", json!({"type": "window"}))?;
    ensure!(
        window["type"] == "window",
        "The browser opened {} instead of a second window",
        window["type"]
    );
    driver.post(session, "/window", json!({"handle": window["handle"]}))?;
    driver.post(session, "/url", json!({"url": url}))?;
    let title = current_title(driver, session);
    let handles = driver.request(
        reqwest::Method::GET,
        &format!("/session/{session}/window/handles"),
        json!({}),
    )?;
    ensure!(
        title == "Stainless synthetic fixture"
            && handles.as_array().map(Vec::len)
                == before.as_array().map(|handles| handles.len() + 1),
        "The second window did not load the fixture beside the existing tabs: {title:?}, {handles}"
    );
    driver.request(
        reqwest::Method::DELETE,
        &format!("/session/{session}/window"),
        json!({}),
    )?;
    driver.post(session, "/window", json!({"handle": original}))?;
    Ok(())
}

const SYNTHETIC_BOOKMARK: &str = "Stainless synthetic bookmark";
const SYNCED_BOOKMARK: &str = "Stainless synced bookmark";

/// The addresses saved under `title`, read through the bookmark manager's own API. With `create`, first saves that address on the bookmarks bar.
fn synthetic_bookmarks(
    driver: &Driver,
    session: &str,
    title: &str,
    create: Option<&str>,
) -> Result<Vec<String>> {
    driver.post(session, "/url", json!({"url": "chrome://bookmarks/"}))?;
    let result = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
                const [title, address, done] = arguments;
                const failed = () => chrome.runtime.lastError && (done({error: chrome.runtime.lastError.message}), true);
                const search = () => chrome.bookmarks.search({title}, found =>
                    failed() || done({addresses: found.map(node => node.url)}));
                if (!globalThis.chrome?.bookmarks) {
                    done({error: 'The bookmark manager has no bookmarks API'});
                } else if (address) {
                    chrome.bookmarks.create({parentId: '1', title, url: address}, () => failed() || search());
                } else {
                    search();
                }
            "#,
            "args": [title, create]
        }),
    )?;
    ensure!(
        result["error"].is_null(),
        "Cannot use the bookmark manager: {}",
        result["error"]
    );
    serde_json::from_value(result["addresses"].clone())
        .with_context(|| format!("Unexpected bookmark search result: {result}"))
}

/// Opens what the browser encrypted with the key in its mock Keychain.
fn decrypt_saved(saved: &[u8]) -> Result<Vec<u8>> {
    // Chromium derives this from the password of its mock Keychain.
    const MOCK_KEY: &str = "af0f762aaf6d7d11581b7aa8ce7218de";
    const SPACES: &str = "20202020202020202020202020202020";
    // The name of the key: `v10`, or `s`, eight digits and a dot after a rotation.
    let tag = match saved {
        [b'v', b'1', b'0', ..] => 3,
        [b's', id @ .., _] if id.get(8) == Some(&b'.') => 10,
        _ => bail!("This is not encrypted"),
    };
    let mut openssl = Command::new("/usr/bin/openssl")
        .args(["enc", "-d", "-aes-128-cbc", "-K", MOCK_KEY, "-iv", SPACES])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    openssl
        .stdin
        .take()
        .context("No input")?
        .write_all(&saved[tag..])?;
    let decrypted = openssl.wait_with_output()?;
    ensure!(decrypted.status.success(), "The key does not open this");
    Ok(decrypted.stdout)
}

/// The bookmarks that a profile has on disk, which are only there encrypted.
fn saved_bookmarks(profile: &Path) -> Result<Option<Value>> {
    let folder = profile.join("Default");
    ensure!(
        !folder.join("Bookmarks").exists(),
        "The profile has its bookmarks in plain text"
    );
    let path = folder.join("EncryptedBookmarks2");
    if !path.exists() {
        return Ok(None);
    }
    let bookmarks = decrypt_saved(&fs::read(path)?).context("Cannot read the saved bookmarks")?;
    Ok(Some(serde_json::from_slice(&bookmarks)?))
}

/// The addresses saved under `title` on the bookmarks bar.
fn bookmarks_bar_addresses(file: &Value, title: &str) -> Vec<String> {
    file["roots"]["bookmark_bar"]["children"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|node| node["type"] == "url" && node["name"] == title)
        .filter_map(|node| node["url"].as_str().map(str::to_owned))
        .collect()
}

fn seed_threat_list(profile: &Path) -> Result<()> {
    let directory = profile.join("Stainless Threat Lists");
    fs::create_dir_all(&directory)?;
    fs::write(
        directory.join("hagezi-tif-mini.txt"),
        format!("# Synthetic Stainless smoke list\n{THREAT_TEST_HOST}\n"),
    )?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as f64;
    fs::write(
        directory.join("metadata.json"),
        serde_json::to_vec(&json!({"hagezi-tif-mini": {"etag": "", "lastSuccess": now}}))?,
    )?;
    Ok(())
}

fn current_title(driver: &Driver, session: &str) -> String {
    driver
        .post(
            session,
            "/execute/sync",
            json!({"script": "return document.title;", "args": []}),
        )
        .ok()
        .and_then(|title| title.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn expect_threat_warning(driver: &Driver, session: &str, url: &str) -> Result<()> {
    // ChromeDriver can report the blocked navigation as an error; the page is
    // still the committed warning, so inspect it instead of the response.
    let navigation: Value = driver
        .client
        .post(format!("{}/session/{session}/url", driver.endpoint))
        .json(&json!({"url": url}))
        .send()?
        .json()?;
    let warning = driver.post(session, "/execute/sync", json!({
        "script": "return {heading: document.querySelector('#main-message h1')?.textContent.trim(), text: document.body.innerText, proceed: !!document.getElementById('proceed-link'), fixtureLoaded: document.title === 'Stainless synthetic fixture'};",
        "args": []
    }))?;
    ensure!(
        warning["heading"] == "Stainless blocked a dangerous site"
            && warning["text"]
                .as_str()
                .is_some_and(|text| text.contains(THREAT_TEST_HOST))
            && warning["proceed"] == true
            && warning["fixtureLoaded"] == false,
        "Listed synthetic host was not blocked at {url}: {warning}; navigation: {navigation}"
    );
    Ok(())
}

fn check_threat_protection(driver: &Driver, session: &str, fixture: &Fixture) -> Result<Value> {
    let port = fixture.address.port();
    // A subdomain label Chromium accepts but list syntax does not must still
    // match its listed parent.
    expect_threat_warning(
        driver,
        session,
        &format!("http://a-.{THREAT_TEST_HOST}:{port}/listed-threat"),
    )?;
    let listed = format!("http://{THREAT_TEST_HOST}:{port}/listed-threat");
    expect_threat_warning(driver, session, &listed)?;
    driver.post(
        session,
        "/execute/sync",
        json!({
            "script": "document.getElementById('proceed-link').click(); return true;",
            "args": []
        }),
    )?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while current_title(driver, session) != "Stainless synthetic fixture" {
        ensure!(
            Instant::now() < deadline,
            "Proceeding past the threat warning did not load the synthetic site"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    driver.post(session, "/url", json!({"url": fixture.url("/normal")}))?;
    driver.post(session, "/url", json!({"url": listed}))?;
    ensure!(
        current_title(driver, session) == "Stainless synthetic fixture",
        "The session-only threat exception was not kept"
    );
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://settings/security"}),
    )?;
    let status = driver.post(session, "/execute/async", json!({
        "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            function roots(root) {
                return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
            }
            const find = selector => roots(document).map(r => r.querySelector(selector)).find(Boolean);
            function check() {
                const toggle = find('#stainlessThreatProtectionToggle');
                const summary = find('#stainlessThreatListSummary')?.textContent.trim();
                const sources = roots(document).flatMap(r => Array.from(r.querySelectorAll('.stainless-threat-list-source')))
                    .map(e => e.textContent.trim());
                if (toggle && toggle.getBoundingClientRect().height > 0 && summary && sources.length) {
                    done({checked: toggle.checked, summary, sources});
                } else if (Date.now() > deadline) {
                    done({error: 'Threat protection settings did not load'});
                } else {
                    setTimeout(check, 100);
                }
            }
            check();
        "#,
        "args": []
    }))?;
    ensure!(
        status["checked"] == true
            && status["sources"]
                .as_array()
                .is_some_and(
                    |sources| sources.iter().any(|source| source
                        .as_str()
                        .is_some_and(|text| text.starts_with(
                            "HaGeZi Threat Intelligence Feeds (mini) (GPL-3.0): 1 domains"
                        )))
                ),
        "Threat protection is not on by default with the synthetic list loaded: {status}"
    );
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://password-manager/settings"}),
    )?;
    let passwords = driver.post(session, "/execute/async", json!({
        "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            function roots(root) {
                return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
            }
            const find = selector => roots(document).map(r => r.querySelector(selector)).find(Boolean);
            function check() {
                const toggle = find('#pwnedPasswordsToggle');
                const checkup = find('password-manager-side-bar')?.shadowRoot?.querySelector('#checkup');
                // The 1200px smoke window uses the collapsed navigation drawer.
                if (toggle && toggle.getBoundingClientRect().height > 0 && checkup) {
                    done({checked: toggle.checked, checkupInSidebar: checkup.getAttribute('href') === '/checkup'});
                } else if (Date.now() > deadline) {
                    done({error: 'Password Manager settings did not load'});
                } else {
                    setTimeout(check, 100);
                }
            }
            check();
        "#,
        "args": []
    }))?;
    ensure!(
        passwords["checked"] == false && passwords["checkupInSidebar"] == true,
        "Breach checks are not opt-in or Checkup is unavailable: {passwords}"
    );
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://password-manager/checkup"}),
    )?;
    let checkup = driver.post(session, "/execute/async", json!({
        "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            function roots(root) {
                return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
            }
            function check() {
                const section = roots(document).map(r => r.querySelector('checkup-section')).find(Boolean);
                if (section && section.getBoundingClientRect().height > 0) {
                    done({path: location.pathname});
                } else if (Date.now() > deadline) {
                    done({error: 'Checkup did not render', path: location.pathname});
                } else {
                    setTimeout(check, 100);
                }
            }
            check();
        "#,
        "args": []
    }))?;
    ensure!(
        checkup["path"] == "/checkup" && checkup.get("error").is_none(),
        "Password Manager Checkup is unavailable: {checkup}"
    );
    Ok(json!({"settings": status, "password_manager": passwords, "checkup": checkup}))
}

fn check_builtin_policies(driver: &Driver, session: &str) -> Result<Value> {
    driver.post(session, "/url", json!({"url": "chrome://policy/"}))?;
    let policies = driver.post(session, "/execute/async", json!({
        "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            function check() {
                const group = document.querySelector('policy-app')?.policyGroups_?.find(g => g.id === 'chrome');
                if (group) {
                    done(Object.fromEntries(group.policies.filter(p => p.source === 'stainless').map(p => [p.name, p])));
                } else if (Date.now() > deadline) {
                    done({error: 'Policy UI did not load'});
                } else {
                    setTimeout(check, 100);
                }
            }
            check();
        "#,
        "args": []
    }))?;
    for (name, value) in [
        ("BrowserSignin", json!(0)),
        ("SyncDisabled", json!(true)),
        ("TranslateEnabled", json!(false)),
        ("SearchSuggestEnabled", json!(false)),
        ("SpellCheckServiceEnabled", json!(false)),
        ("SafeBrowsingProtectionLevel", json!(0)),
        ("MetricsReportingEnabled", json!(false)),
        ("NetworkPredictionOptions", json!(2)),
        ("DefaultGeolocationSetting", json!(2)),
        ("EnableMediaRouter", json!(false)),
        ("BrowserGuestModeEnabled", json!(false)),
    ] {
        validate_builtin_policy(name, &policies[name], &value)?;
    }
    // Pwned Passwords checks are a user choice, not forced off by Stainless.
    ensure!(
        policies["PasswordLeakDetectionEnabled"].is_null(),
        "Stainless still forces password breach checks off: {}",
        policies["PasswordLeakDetectionEnabled"]
    );
    Ok(policies)
}

fn validate_builtin_policy(name: &str, policy: &Value, expected: &Value) -> Result<()> {
    // PolicyLevel::kMandatory and PolicyScope::kMachine in policy.mojom.
    const MANDATORY_LEVEL: u64 = 1;
    const MACHINE_SCOPE: u64 = 1;
    ensure!(
        policy.get("value") == Some(expected)
            && policy.get("source").and_then(Value::as_str) == Some("stainless")
            && policy.get("level").and_then(Value::as_u64) == Some(MANDATORY_LEVEL)
            && policy.get("scope").and_then(Value::as_u64) == Some(MACHINE_SCOPE),
        "Missing effective Stainless restriction {name} with value {expected}: {policy}"
    );
    Ok(())
}

/// What a page at `origin` can load and show.
#[derive(Debug, PartialEq)]
struct BlockerProbe {
    /// A script that EasyList blocks by its path loaded.
    listed_script: bool,
    /// A script that no rule matches loaded.
    plain_script: bool,
    /// An element that EasyList hides is visible: in the page, and in a frame in
    /// quirks mode, which compares class names differently.
    listed_element: bool,
    listed_quirks_element: bool,
    /// A script and an element that only the Italian list names.
    regional_script: bool,
    regional_element: bool,
    /// Elements that no rule matches are visible in both.
    plain_elements: bool,
}

fn blocker_probe(driver: &Driver, session: &str, origin: &str) -> Result<BlockerProbe> {
    driver.post(session, "/url", json!({"url": format!("{origin}/second")}))?;
    let result = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
                const done = arguments[arguments.length - 1];
                const load = path => new Promise(resolve => {
                    const script = document.createElement('script');
                    script.onload = () => resolve(true);
                    script.onerror = () => resolve(false);
                    script.src = path;
                    document.head.append(script);
                });
                const shows = (doc, name) => {
                    const element = doc.createElement('div');
                    element.className = name;
                    element.textContent = 'synthetic';
                    doc.body.append(element);
                    return doc.defaultView.getComputedStyle(element).display !== 'none';
                };
                const frame = document.createElement('iframe');
                document.body.append(frame);
                const quirks = frame.contentDocument;
                quirks.open();
                quirks.write('<html><body></body></html>');
                quirks.close();
                Promise.all(['/pagead/conversion.js', '/plain.js', '/manzoni_hp.js'].map(load)).then(([listed, plain, regional]) => done({
                    listed,
                    plain,
                    regional,
                    regionalElement: shows(document, 'banner_pubblicita'),
                    element: shows(document, 'adLeaderboard'),
                    quirksMode: quirks.compatMode === 'BackCompat',
                    quirksElement: shows(quirks, 'adLeaderboard'),
                    plainElements: shows(document, 'story') && shows(quirks, 'story')
                }));
            "#,
            "args": []
        }),
    )?;
    ensure!(
        result["quirksMode"] == true,
        "The blocker probe has no quirks mode frame: {result}"
    );
    let field = |name: &str| {
        result[name]
            .as_bool()
            .with_context(|| format!("The blocker probe returned {result}"))
    };
    Ok(BlockerProbe {
        listed_script: field("listed")?,
        plain_script: field("plain")?,
        listed_element: field("element")?,
        listed_quirks_element: field("quirksElement")?,
        regional_script: field("regional")?,
        regional_element: field("regionalElement")?,
        plain_elements: field("plainElements")?,
    })
}

/// Runs `body` with the ads and trackers settings `page`, `find` in it and `done`.
fn run_in_blocker_settings(
    driver: &Driver,
    session: &str,
    body: &str,
    args: Value,
) -> Result<Value> {
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://settings/content/ads"}),
    )?;
    let script = format!(
        r#"
            const args = Array.from(arguments);
            const done = args.pop();
            const deadline = Date.now() + 15000;
            function roots(root) {{
                return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
            }}
            function check() {{
                const page = roots(document).map(r => r.querySelector('settings-ads-page')).find(Boolean);
                const find = selector => page?.shadowRoot && roots(page.shadowRoot).map(r => r.querySelector(selector)).find(Boolean);
                // A settings subpage is positioned absolutely, so only its contents have a height.
                const option = find('#blockRadioOption');
                if (option?.getBoundingClientRect().height > 0) {{
                    {body}
                }} else if (Date.now() > deadline) {{
                    done({{
                        error: 'The ads and trackers settings did not load',
                        address: location.href,
                        page: Boolean(page),
                        option: Boolean(option)
                    }});
                }} else {{
                    setTimeout(check, 100);
                }}
            }}
            check();
        "#
    );
    driver.post(
        session,
        "/execute/async",
        json!({"script": script, "args": args}),
    )
}

/// Types `rules` on the settings page, saves them and returns the messages there.
fn save_blocker_rules(driver: &Driver, session: &str, rules: &str) -> Result<Vec<String>> {
    let result = run_in_blocker_settings(
        driver,
        session,
        r#"
            const [rules] = args;
            const input = find('#rulesInput');
            const save = find('#saveRules');
            const status = find('#rulesStatus');
            const wait = condition => new Promise((resolve, reject) => {
                const poll = () => condition() ? resolve() :
                    Date.now() > deadline ? reject(new Error(`Timed out: ${condition}`)) : setTimeout(poll, 50);
                poll();
            });
            (async () => {
                // The page fills in the saved rules when it has them.
                await new Promise(resolve => setTimeout(resolve, 500));
                input.value = rules;
                await wait(() => !save.disabled);
                save.click();
                await wait(() => save.disabled);
                done({messages: Array.from(status.children, e => e.textContent.trim())});
            })().catch(error => done({error: String(error)}));
        "#,
        json!([rules]),
    )?;
    serde_json::from_value(result["messages"].clone())
        .with_context(|| format!("Cannot save blocker rules: {result}"))
}

/// The user's rules block, allow, hide and show, and a line that cannot work is named.
fn check_custom_blocker_rules(driver: &Driver, session: &str, origin: &str) -> Result<()> {
    let messages = save_blocker_rules(
        driver,
        session,
        &format!(
            "/plain.js$script\n@@/pagead/conversion.js$script\n/[a-z]+/\n\
             {BLOCKER_TEST_HOST}##.story\n{BLOCKER_TEST_HOST}#@#.adLeaderboard"
        ),
    )?;
    ensure!(
        messages == ["Rules in use: 4", "Line 3 cannot be used: /[a-z]+/"],
        "The blocker settings describe custom rules wrongly: {messages:?}"
    );
    let custom = blocker_probe(driver, session, origin)?;
    ensure!(
        custom
            == BlockerProbe {
                listed_script: true,
                plain_script: false,
                listed_element: true,
                listed_quirks_element: true,
                regional_script: true,
                regional_element: true,
                plain_elements: false,
            },
        "Custom blocker rules do not win over the lists: {custom:?}"
    );
    let messages = save_blocker_rules(driver, session, "")?;
    ensure!(
        messages.is_empty(),
        "Removed blocker rules are still described: {messages:?}"
    );
    let removed = blocker_probe(driver, session, origin)?;
    ensure!(
        removed
            == BlockerProbe {
                listed_script: false,
                plain_script: true,
                listed_element: false,
                listed_quirks_element: false,
                regional_script: true,
                regional_element: true,
                plain_elements: true,
            },
        "Removed blocker rules still apply: {removed:?}"
    );
    Ok(())
}

/// Clicks the switch of the Italian list and returns the languages that are on after it.
fn toggle_italian_list(driver: &Driver, session: &str) -> Result<Vec<String>> {
    let result = run_in_blocker_settings(
        driver,
        session,
        r#"
            const toggles = () => roots(page.shadowRoot)
                .flatMap(r => Array.from(r.querySelectorAll('cr-toggle[data-language]')));
            const wait = condition => new Promise((resolve, reject) => {
                const poll = () => condition() ? resolve() :
                    Date.now() > deadline ? reject(new Error(`Timed out: ${condition}`)) : setTimeout(poll, 50);
                poll();
            });
            (async () => {
                await wait(() => toggles().length > 0);
                const italian = toggles().find(toggle => toggle.dataset.language === 'it');
                const label = find('#regional-it').textContent;
                const before = italian.checked;
                italian.click();
                await wait(() => italian.checked !== before);
                // The answer of the browser process comes after the click.
                await new Promise(resolve => setTimeout(resolve, 500));
                done({label, on: toggles().filter(t => t.checked).map(t => t.dataset.language)});
            })().catch(error => done({error: String(error)}));
        "#,
        json!([]),
    )?;
    ensure!(
        result["label"] == "Italian",
        "Cannot switch a regional list: {result}"
    );
    Ok(serde_json::from_value(result["on"].clone())?)
}

/// A regional list blocks and hides only while it is on.
fn check_regional_list(driver: &Driver, session: &str, origin: &str) -> Result<()> {
    for on in [true, false] {
        let languages = toggle_italian_list(driver, session)?;
        ensure!(
            languages == if on { vec!["it"] } else { vec![] },
            "The settings show the wrong regional lists: {languages:?}"
        );
        let probe = blocker_probe(driver, session, origin)?;
        ensure!(
            probe
                == BlockerProbe {
                    listed_script: false,
                    plain_script: true,
                    listed_element: false,
                    listed_quirks_element: false,
                    regional_script: !on,
                    regional_element: !on,
                    plain_elements: true,
                },
            "With the Italian list on: {on}, the page has {probe:?}"
        );
    }
    Ok(())
}

/// Blocking is on by default, one site can be allowed, and the settings page is there.
fn check_blocker(driver: &Driver, session: &str, fixture: &Fixture) -> Result<Value> {
    let origin = format!("http://{BLOCKER_TEST_HOST}:{}", fixture.address.port());
    // The rules are opened in the background when the browser starts.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let probe = blocker_probe(driver, session, &origin)?;
        ensure!(
            probe.plain_script
                && probe.plain_elements
                && probe.regional_script
                && probe.regional_element,
            "The blocker stopped something that no rule matches: {probe:?}"
        );
        if !probe.listed_script {
            ensure!(
                !probe.listed_element && !probe.listed_quirks_element,
                "An element that EasyList hides is visible: {probe:?}"
            );
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "A script that EasyList blocks was loaded"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    check_custom_blocker_rules(driver, session, &origin)?;
    check_regional_list(driver, session, &origin)?;
    let page = run_in_blocker_settings(
        driver,
        session,
        r#"
            chrome.send('setCategoryPermissionForPattern', [args[0], '', 'ads', 'allow', false]);
            done({shown: true});
        "#,
        json!([origin]),
    )?;
    ensure!(
        page["shown"] == true,
        "Cannot use the blocker settings: {page}"
    );
    let allowed = blocker_probe(driver, session, &origin)?;
    ensure!(
        allowed
            == BlockerProbe {
                listed_script: true,
                plain_script: true,
                listed_element: true,
                listed_quirks_element: true,
                regional_script: true,
                regional_element: true,
                plain_elements: true,
            },
        "Allowing ads on one site still blocks or hides something: {allowed:?}"
    );
    Ok(json!({
        "blocked_by_default": true,
        "ad_elements_hidden_by_default": true,
        "custom_rules": true,
        "regional_lists": true,
        "site_exception": true
    }))
}

/// The browser must not save which sites it filtered.
fn check_blocker_storage(profile: &Path) -> Result<()> {
    let preferences: Value =
        serde_json::from_slice(&fs::read(profile.join("Default/Preferences"))?)?;
    let exceptions = &preferences["profile"]["content_settings"]["exceptions"];
    ensure!(
        exceptions["subresource_filter"]
            .as_object()
            .is_some_and(|sites| sites.len() == 1),
        "The site exception is not in the profile"
    );
    ensure!(
        exceptions["subresource_filter_data"]
            .as_object()
            .is_none_or(|sites| sites.is_empty()),
        "The profile lists sites that the blocker filtered"
    );
    Ok(())
}

fn check_component_delivery(driver: &Driver, session: &str) -> Result<()> {
    driver.post(session, "/url", json!({"url": "chrome://components/"}))?;
    let controls = driver.post(session, "/execute/async", json!({
        "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            function check() {
                const statuses = Array.from(document.querySelectorAll('[id^="status-"]'));
                if (statuses.length > 0) {
                    done({
                        id: statuses[0].id.slice('status-'.length),
                        removed: document.querySelectorAll('.button-check-update').length === 0,
                        unavailable: document.body.textContent.includes('Built-in component updates are unavailable in Stainless.')
                    });
                } else if (Date.now() > deadline) {
                    done({error: 'Component UI did not load'});
                } else {
                    setTimeout(check, 100);
                }
            }
            check();
        "#,
        "args": []
    }))?;
    ensure!(
        controls["removed"] == true && controls["unavailable"] == true,
        "Component delivery was not explicitly unavailable: {controls}"
    );
    let status = driver.post(session, "/execute/async", json!({
        "script": r#"
            const done = arguments[arguments.length - 1];
            chrome.send('checkUpdate', [arguments[0]]);
            import('chrome://resources/js/cr.js')
                .then(module => module.sendWithPromise('requestComponentsData'))
                .then(data => done(data.components.length > 0 && data.components.every(component =>
                    component.status.includes('Built-in component updates are unavailable in Stainless.'))),
                    error => done({error: String(error)}));
        "#,
        "args": [controls["id"]]
    }))?;
    ensure!(
        status == true,
        "Forced component update did not remain unavailable: {status}"
    );
    Ok(())
}

/// Changes a setting on the Appearance page, or only reads it when `value` is null.
fn change_appearance(driver: &Driver, session: &str, key: &str, value: Value) -> Result<Value> {
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://settings/appearance"}),
    )?;
    driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const [key, value, done] = arguments;
            chrome.settingsPrivate.getPref(key).then(async before => {
                const saved = value === null || await chrome.settingsPrivate.setPref(key, value);
                done({before: before.value, saved});
            }, error => done({error: String(error)}));
        "#, "args": [key, value]}),
    )
}

/// Makes `name` the search engine of the profile, and adds it at `url` if it is not there yet.
fn set_search_engine(driver: &Driver, session: &str, name: &str, url: &str) -> Result<()> {
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://settings/searchEngines"}),
    )?;
    let set = driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const [name, url, done] = arguments;
            import('chrome://resources/js/cr.js').then(async ({sendWithPromise}) => {
                const find = async () => Object.values(await sendWithPromise('getSearchEnginesList')).flat()
                    .find(engine => engine.name === name || engine.displayName === name);
                if (url && !await find()) {
                    chrome.send('searchEngineEditStarted', [null]);
                    chrome.send('searchEngineEditCompleted', [name, 'fixture', url]);
                }
                chrome.send('setDefaultSearchEngine', [(await find()).id, 2, null]);
                done((await find()).default);
            }).catch(error => done(String(error)));
        "#, "args": [name, url]}),
    )?;
    ensure!(
        set == true,
        "{name} did not become the search engine: {set}"
    );
    Ok(())
}

fn wait_for_address(driver: &Driver, session: &str, expected: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let address = driver.post(
            session,
            "/execute/sync",
            json!({"script": "return location.href;", "args": []}),
        )?;
        if address == expected {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "The quick search opened {address}, not {expected}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The new tab page is on by default, contacts nobody until a search, keeps what the user chose,
/// and gives way to the search engine's page.
fn check_new_tab_page(driver: &Driver, session: &str, fixture: &Fixture) -> Result<()> {
    let open = |script: &str| -> Result<Value> {
        driver.post(session, "/url", json!({"url": "chrome://newtab/"}))?;
        driver.post(
            session,
            "/execute/async",
            json!({"script": format!(r#"
                const done = arguments[arguments.length - 1];
                const deadline = Date.now() + 15000;
                const $ = selector => document.querySelector(selector);
                const until = async (what, ready) => {{
                    while (!ready()) {{
                        if (Date.now() > deadline) throw new Error('Never happened: ' + what);
                        await new Promise(resolve => setTimeout(resolve, 50));
                    }}
                }};
                const box = section => Array.from(document.querySelectorAll('#section-list label'))
                    .find(label => label.textContent === section).querySelector('input');
                const cards = () => Array.from(document.querySelectorAll('#sections section')).map(card => card.ariaLabel);
                (async () => {{
                    await until('the page', () => $('#kinds input'));
                    {script}
                }})().then(done, error => done({{error: String(error), address: location.href}}));
            "#), "args": []}),
        )
    };

    let first = open(
        r#"
        const sites = {};
        for (const input of document.querySelectorAll('#kinds input')) {
            input.click();
            sites[input.parentElement.textContent] = $('#site').textContent;
        }
        $('#query').value = 'synthetic words';
        $('#query').dispatchEvent(new InputEvent('input', {bubbles: true}));
        const notice = !$('#notice').hidden;
        const before = cards();
        $('#customize').click();
        box('Privacy').click();
        box('This window').click();
        await until('two sections', () => cards().length === 2);
        $('#show-section-5-up').focus();
        $('#show-section-5-up').click();
        await until('the new order', () => cards()[0] === 'This window');
        await until('the use of the window', () => Array.from(document.querySelectorAll('#sections li'))
            .slice(2, 4).every(row => /[0-9] (MB|GB|%)$/.test(row.innerText)));
        await new Promise(resolve => setTimeout(resolve, 500));
        const focused = document.activeElement.ariaLabel;
        const rows = Array.from(document.querySelectorAll('#sections li'))
            .filter(row => row.checkVisibility()).map(row => row.innerText.replace(/\s+/g, ' '));
        $('#done').click();
        $('#keep').click();
        await new Promise(resolve => setTimeout(resolve, 500));
        return {
            sites, notice, before, focused, rows, address: location.href,
            remote: performance.getEntriesByType('resource').map(entry => entry.name).filter(name => /^https?:/.test(name)),
        };
    "#,
    )?;
    ensure!(
        first["sites"]
            == json!({
                "Web": "DuckDuckGo",
                "Shopping": "DuckDuckGo Shopping",
                "Wikipedia": "Wikipedia (English)",
                "YouTube": "YouTube",
                "Images": "DuckDuckGo Images",
                "Maps": "Google Maps",
                "News": "DuckDuckGo News",
            })
            && first["notice"] == true
            && first["before"] == json!([])
            && first["focused"] == "Move This window down"
            && first["rows"][0] == "Open tabs 1"
            && first["rows"][4] == "Ad and tracker blocking On"
            && first["address"]
                .as_str()
                .is_some_and(|address| address.starts_with("chrome:"))
            && first["remote"] == json!([]),
        "The new tab page is incomplete or not local: {first}"
    );

    let engine = "Synthetic engine";
    set_search_engine(driver, session, engine, &fixture.url("/normal?words=%s"))?;
    let second = open(
        r#"
        await until('the sections', () => cards().length === 2);
        const found = {notice: !$('#notice').hidden, cards: cards(), site: $('#site').textContent};
        $('#query').value = ' café & 50%+ ';
        setTimeout(() => $('#bar button').click(), 100);
        return found;
    "#,
    )?;
    ensure!(
        second == json!({"notice": false, "cards": ["This window", "Privacy"], "site": engine}),
        "The new tab page did not keep what the user chose: {second}"
    );
    wait_for_address(
        driver,
        session,
        &fixture.url("/normal?words=caf%C3%A9+%26+50%25%2B"),
    )?;

    let sites = open(&format!(
        r#"
        const add = async address => {{
            $('#search-1-address').value = address;
            $('#search-1-address').form.requestSubmit();
        }};
        const chosen = () => $('#search-1 .sites span').textContent;
        $('#customize').click();
        $('#search-1-change').click();
        const byDefault = chosen();
        add('file:///%s');
        await until('the refusal', () => $('#search-1-problem').textContent);
        add('{0}?shop=%s');
        await until('the first site', () => chosen() === '127.0.0.1');
        add('{0}?other=%s');
        await until('the second site', () => chosen() === '127.0.0.1, 127.0.0.1');
        $('#search-1-up').click();
        $('#search-0-show').click();
        const focused = document.activeElement.id;
        await new Promise(resolve => setTimeout(resolve, 500));
        return {{byDefault, focused, chosen: chosen()}};
    "#,
        fixture.url("/normal")
    ))?;
    ensure!(
        sites
            == json!({
                "byDefault": "DuckDuckGo Shopping",
                "focused": "search-1-address",
                "chosen": "127.0.0.1, 127.0.0.1",
            }),
        "Sites of the user cannot be chosen: {sites}"
    );
    let shown = open(
        r#"
        const names = Array.from(document.querySelectorAll('#kinds label')).map(label => label.textContent);
        $('#query').value = 'a b';
        setTimeout(() => $('#other-sites button').click(), 100);
        return names;
    "#,
    )?;
    ensure!(
        shown == json!(["Shopping", "Wikipedia", "YouTube", "Images", "Maps", "News"]),
        "The order of the searches was not kept: {shown}"
    );
    wait_for_address(driver, session, &fixture.url("/normal?other=a+b"))?;
    set_search_engine(driver, session, "DuckDuckGo", "")?;

    // Text on a white picture is readable only if the page covers much of it.
    let picture = open(
        r#"
        const root = document.documentElement;
        const canvas = new OffscreenCanvas(3000, 100);
        const context = canvas.getContext('2d');
        context.fillStyle = 'white';
        context.fillRect(0, 0, canvas.width, canvas.height);
        const choose = file => {
            const transfer = new DataTransfer();
            transfer.items.add(file);
            $('#picture-file').files = transfer.files;
            $('#picture-file').dispatchEvent(new Event('change'));
        };
        $('#background-violet').click();
        const color = root.dataset.background;
        choose(new File(['synthetic'], 'words.png', {type: 'image/png'}));
        await until('the refusal', () => $('#panel-status').textContent);
        const refused = root.dataset.background === color;
        choose(new File([await canvas.convertToBlob()], 'white.png', {type: 'image/png'}));
        await until('the picture', () => root.dataset.background === 'picture' && $('#picture.ready'));
        return {color, refused};
    "#,
    )?;
    ensure!(
        picture == json!({"color": "violet", "refused": true}),
        "The background cannot be chosen: {picture}"
    );
    let kept = open(
        r#"
        await until('the picture', () => $('#picture.ready'));
        const root = document.documentElement;
        const image = new Image();
        image.src = root.style.getPropertyValue('--picture').slice(5, -2);
        await image.decode();
        const veil = parseInt(root.style.getPropertyValue('--veil'));
        $('#remove-picture').click();
        await until('the color', () => root.dataset.background === 'teal');
        return {width: image.naturalWidth, veiled: veil >= 60 && veil < 80, left: !!$('#background-picture')};
    "#,
    )?;
    ensure!(
        kept == json!({"width": 2880, "veiled": true, "left": false}),
        "The picture was not kept, not made readable or not removed: {kept}"
    );

    check_shortcuts(&open, fixture)?;

    let off = open(
        "document.querySelector('#panel .use-engine').click(); await until('the answer', () => !$('#status').hidden); return true;",
    )?;
    ensure!(off == true, "The page cannot be turned off: {off}");
    let on = change_appearance(driver, session, "stainless.new_tab.own_page", json!(true))?;
    ensure!(
        on == json!({"before": false, "saved": true}),
        "The page's own button did not turn it off, or it cannot be turned on: {on}"
    );
    let again = open("await until('the sections', () => cards().length === 2); return cards();")?;
    ensure!(
        again == json!(["This window", "Privacy"]),
        "The sections did not come back: {again}"
    );
    Ok(())
}

/// Sites that the user adds come before the visited ones. Both kinds can be changed, moved and
/// removed, and a removed site does not come back as a visited one.
fn check_shortcuts(open: &dyn Fn(&str) -> Result<Value>, fixture: &Fixture) -> Result<()> {
    let shortcuts = r#"
        const list = $('#shortcuts');
        const part = selector => list.shadowRoot.querySelector(selector);
        const names = () => Array.from(list.shadowRoot.querySelectorAll('.tile')).map(tile => tile.title);
        const fill = async (name, url) => {
            // The dialog empties its fields when it opens.
            await until('the dialog', () => part('#dialog')?.open);
            await list.updateComplete;
            part('#dialogInputName').value = name;
            part('#dialogInputUrl').value = url;
            await until('a complete form', () => !part('#dialog .action-button').disabled);
            part('#dialog .action-button').click();
            await until('the dialog to close', () => !part('#dialog')?.open);
        };
        const menu = async (name, item) => {
            const tile = Array.from(list.shadowRoot.querySelectorAll('.tile')).find(tile => tile.title === name);
            tile.querySelector('#actionMenuButton').click();
            await until('the menu', () => part('#actionMenu').open);
            part(item).click();
        };
        await until('the button to add a site', () => part('#addShortcut') && !part('#addShortcut').hidden);
    "#;
    let added = open(&format!(
        r#"{shortcuts}
        const visited = names();
        for (const [name, path] of [['First', 'first'], ['Second', 'second']]) {{
            part('#addShortcut').click();
            await fill(name, '{0}' + path);
            await until(name, () => names().includes(name));
        }}
        await menu('Second', '#actionMenuViewOrEdit');
        await fill('Changed', '{0}second');
        await until('the new name', () => names().includes('Changed'));
        return {{visited: visited.length > 0, first: names().slice(0, 2), more: names().length === visited.length + 2}};
    "#,
        fixture.url("/shortcut-")
    ))?;
    ensure!(
        added == json!({"visited": true, "first": ["First", "Changed"], "more": true}),
        "Sites cannot be added to the new tab page: {added}"
    );
    let removed = open(&format!(
        r#"{shortcuts}
        await until('the kept sites', () => names().includes('Changed'));
        const before = names();
        await menu('First', '#actionMenuRemove');
        await until('the added site to go', () => !names().includes('First'));
        const visited = before[2];
        await menu(visited, '#actionMenuRemove');
        await until('the visited site to go', () => !names().includes(visited));
        part('#undo').click();
        await until('the visited site', () => names().includes(visited));
        await menu(visited, '#actionMenuViewOrEdit');
        await fill('Pinned', part('#dialogInputUrl').value);
        await until('the pinned site', () => names()[1] === 'Pinned');
        return {{first: names().slice(0, 2), once: !names().includes(visited)}};
    "#
    ))?;
    ensure!(
        removed == json!({"first": ["Changed", "Pinned"], "once": true}),
        "Sites on the new tab page cannot be removed or kept: {removed}"
    );
    Ok(())
}

/// The options that Stainless adds are in a group of their own and marked among Chromium's.
fn check_settings_marks(driver: &Driver, session: &str) -> Result<()> {
    for (page, heading, marked) in [
        ("proxy", "Proxy and VPN", json!([])),
        ("firewall", "Firewall", json!([])),
        ("macros", "Macros", json!([])),
        ("ytTv", "yt-tv", json!([])),
        (
            "appearance",
            "Appearance",
            json!([
                "stainlessNewTabPage",
                "stainlessSidebarLayout",
                "stainlessTabTree"
            ]),
        ),
        ("system", "System", json!([])),
    ] {
        driver.post(
            session,
            "/url",
            json!({"url": format!("chrome://settings/{page}")}),
        )?;
        let found = driver.post(
            session,
            "/execute/async",
            json!({"script": r#"
                const [heading, done] = arguments;
                const deadline = Date.now() + 15000;
                const roots = root => [root, ...Array.from(root.querySelectorAll('*'))
                    .filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
                const all = selector => roots(document).flatMap(r => Array.from(r.querySelectorAll(selector)));
                (function check() {
                    const titles = all('settings-section').filter(s => s.checkVisibility()).map(s => s.pageTitle);
                    const menu = all('settings-menu').find(m => m.checkVisibility());
                    if ((!titles.includes(heading) || !menu) && Date.now() < deadline) {
                        setTimeout(check, 100);
                        return;
                    }
                    const entries = Array.from(menu?.shadowRoot.querySelectorAll('[role=menuitem]') ?? []);
                    const separator = menu?.shadowRoot.querySelector('.menu-separator');
                    done({
                        titles: titles.includes(heading),
                        own: entries.filter(e => separator.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_PRECEDING)
                            .map(e => e.querySelector('.menu-label').textContent.trim()),
                        marked: all('settings-toggle-button').filter(b => b.stainless &&
                            b.shadowRoot.querySelector('stainless-mark')?.shadowRoot.querySelector('img').naturalWidth)
                            .map(b => b.id),
                        text: all('stainless-proxy-settings, stainless-firewall-settings, stainless-macros-settings').length,
                    });
                })();
            "#, "args": [heading]}),
        )?;
        ensure!(
            found["titles"] == true
                && found["own"]
                    == json!([
                        "Vault",
                        "Sync",
                        "Proxy and VPN",
                        "Firewall",
                        "Local Services",
                        "Macros",
                        "yt-tv"
                    ])
                && found["marked"] == marked
                && found["text"] == usize::from(["proxy", "firewall", "macros"].contains(&page)),
            "Settings of Stainless on the page {page}: {found}"
        );
    }
    Ok(())
}

/// yt-tv is off at first. Its settings refuse unsafe addresses and ask whether yt-tv is there, and the
/// new tab page can then search in it.
fn check_yt_tv(driver: &Driver, session: &str, fixture: &Fixture) -> Result<()> {
    driver.post(session, "/url", json!({"url": "chrome://settings/ytTv"}))?;
    let settings = driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const [address, done] = arguments;
            const deadline = Date.now() + 15000;
            const until = async (what, check) => {
                for (;;) {
                    const value = check();
                    if (value) return value;
                    if (Date.now() > deadline) throw new Error('Never happened: ' + what);
                    await new Promise(resolve => setTimeout(resolve, 50));
                }
            };
            const find = (root, name) => root.querySelector(name) ?? Array.from(root.querySelectorAll('*'))
                .filter(e => e.shadowRoot).map(e => find(e.shadowRoot, name)).find(Boolean);
            (async () => {
                const root = (await until('the settings', () => find(document, 'stainless-yt-tv-settings'))).shadowRoot;
                const $ = selector => root.querySelector(selector);
                await until('the address', () => $('#address')?.value);
                const before = {on: $('#on').checked, address: $('#address').value, locked: $('#save').disabled};
                const status = async text => {
                    await until(text, () => $('#status').textContent.includes(text));
                    return $('#status').hasAttribute('invalid');
                };
                const save = async value => {
                    $('#address').value = value;
                    await new Promise(resolve => setTimeout(resolve, 100));
                    $('#save').click();
                };
                $('#address').value = address;
                await new Promise(resolve => setTimeout(resolve, 100));
                $('#on').click();
                const found = await status('yt-tv 9.8.7 answers');
                await save('http://tv.example.test');
                const unsafe = await status('Not saved');
                await save(address);
                const again = await status('yt-tv 9.8.7 answers');
                return {before, found, unsafe, again};
            })().then(done, error => done({error: String(error)}));
        "#, "args": [fixture.url("")]}),
    )?;
    ensure!(
        settings
            == json!({
                "before": {"on": false, "address": "http://127.0.0.1:21020/", "locked": true},
                "found": false, "unsafe": true, "again": false,
            }),
        "The settings of yt-tv are wrong: {settings}"
    );
    driver.post(session, "/url", json!({"url": "chrome://newtab/"}))?;
    let sites = driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const done = arguments[0];
            const $ = selector => document.querySelector(selector);
            const deadline = Date.now() + 15000;
            (function check() {
                const change = Array.from(document.querySelectorAll('button'))
                    .find(b => b.ariaLabel === 'Change the sites for YouTube');
                if (!change) {
                    if (Date.now() > deadline) return done('no quick search');
                    if (!check.opened && $('#customize')) { check.opened = true; $('#customize').click(); }
                    return setTimeout(check, 100);
                }
                const item = change.id.replace('-change', '');
                change.click();
                done(Array.from(document.querySelectorAll(`input[type=checkbox][id^="${item}-http"]`))
                    .map(input => [input.closest('label').textContent, input.id.slice(item.length + 1), input.checked]));
            })();
        "#, "args": []}),
    )?;
    ensure!(
        sites
            == json!([
                [
                    "YouTube",
                    "https://www.youtube.com/results?search_query=%s",
                    false
                ],
                ["yt-tv", fixture.url("/search?q=%s"), false],
            ]),
        "The new tab page does not offer yt-tv: {sites}"
    );
    let search = || {
        open_warning(
            driver,
            session,
            "https://www.youtube.com/results?search_query=night+trains",
        )
    };
    search()?;
    let results = fixture.url("/search?q=night+trains");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let address = driver
            .post(
                session,
                "/execute/sync",
                json!({"script": "return location.href", "args": []}),
            )
            // The page may be changing right now.
            .unwrap_or_default();
        if address == results.as_str() {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "A search on YouTube opened {address}, not yt-tv"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    driver.post(session, "/url", json!({"url": "chrome://settings/ytTv"}))?;
    let off = driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const done = arguments[0];
            const deadline = Date.now() + 15000;
            const find = (root, name) => root.querySelector(name) ?? Array.from(root.querySelectorAll('*'))
                .filter(e => e.shadowRoot).map(e => find(e.shadowRoot, name)).find(Boolean);
            (function check() {
                const toggle = find(document, 'stainless-yt-tv-settings')?.shadowRoot.querySelector('#search');
                if (toggle?.checked && !toggle.disabled) {
                    toggle.click();
                    return setTimeout(() => done(toggle.checked), 500);
                }
                if (Date.now() > deadline) return done('never on');
                setTimeout(check, 50);
            })();
        "#, "args": []}),
    )?;
    ensure!(
        off == false,
        "Searches in yt-tv cannot be turned off: {off}"
    );
    // YouTube has no address in this test.
    let page = search()?;
    ensure!(
        page["address"] == "chrome-error://chromewebdata/",
        "A search on YouTube opened {page} with yt-tv turned off for searches"
    );
    Ok(())
}

/// The resources page shows real numbers and says why it does not act on a tab.
fn check_resources_page(driver: &Driver, session: &str) -> Result<()> {
    driver.post(session, "/url", json!({"url": "stainless://usage/"}))?;
    let found = driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const done = arguments[0];
            const deadline = Date.now() + 20000;
            const until = async (what, check) => {
                while (!check()) {
                    if (Date.now() > deadline) throw new Error(`Never happened: ${what}`);
                    await new Promise(resolve => setTimeout(resolve, 100));
                }
            };
            const rows = () => Array.from(document.querySelectorAll('#rows tr'));
            const own = () => rows().find(row => row.querySelector('.title').textContent === 'Resources');
            const value = (row, name) => row.querySelector(`[data-column=${name}] .value`).textContent;
            const buttons = () => Array.from(document.querySelectorAll('#actions button'))
                .filter(button => button.checkVisibility()).map(button => button.id);
            (async () => {
                await until('numbers', () => own() && ['cpu', 'memory', 'network', 'energy']
                    .every(name => !value(own(), name).includes('Measuring')));
                const before = buttons();
                const shared = rows().find(row => row.querySelector('.title').textContent === 'Browser');
                shared.querySelector('input').click();
                const forShared = buttons();
                own().querySelector('input').click();
                const forTab = buttons();
                document.querySelector('#end').click();
                await until('an answer', () => document.querySelector('#result').textContent);
                done({
                    memory: parseFloat(value(own(), 'memory')) > 0,
                    cpu: /^[0-9.,]+ %$/.test(value(own(), 'cpu')),
                    before, forShared, forTab,
                    chosen: own().querySelector('input').checked,
                    refused: document.querySelector('#result').textContent.includes('it shows this page'),
                    sleep: document.querySelector('#sleep-minutes').value,
                    limit: document.querySelector('#memory-limit').value,
                });
            })().catch(error => done({error: String(error), text: document.body.innerText}));
        "#, "args": []}),
    )?;
    ensure!(
        found
            == json!({
                "memory": true,
                "cpu": true,
                "before": [],
                "forShared": [],
                "forTab": ["sleep", "pause", "end"],
                "chosen": true,
                "refused": true,
                "sleep": "60",
                "limit": "0",
            }),
        "The resources page is wrong: {found}"
    );
    Ok(())
}

/// The sidebar layout moves the tabs to the side and gives the page a frame. Turning it off brings everything back.
fn check_sidebar_layout(driver: &Driver, session: &str) -> Result<()> {
    const LAYOUT: &str = "stainless.sidebar_layout.on";
    const VERTICAL: &str = "vertical_tabs.enabled";
    let size = || -> Result<(i64, i64)> {
        let mut last = (0, 0);
        // The window takes a moment to lay out again.
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(100));
            let now = driver.post(
                session,
                "/execute/sync",
                json!({"script": "return [innerWidth, innerHeight];", "args": []}),
            )?;
            let now = (
                now[0].as_i64().context("The page has no width")?,
                now[1].as_i64().context("The page has no height")?,
            );
            if now == last {
                return Ok(now);
            }
            last = now;
        }
        bail!("The page never stopped changing its size")
    };
    change_appearance(driver, session, LAYOUT, Value::Null)?;
    let before = size()?;
    let on = change_appearance(driver, session, LAYOUT, json!(true))?;
    let framed = size()?;
    let vertical = change_appearance(driver, session, VERTICAL, Value::Null)?;
    let off = change_appearance(driver, session, LAYOUT, json!(false))?;
    let after = size()?;
    let horizontal = change_appearance(driver, session, VERTICAL, Value::Null)?;
    change_appearance(driver, session, LAYOUT, json!(true))?;
    change_appearance(driver, session, VERTICAL, json!(false))?;
    let chosen = change_appearance(driver, session, LAYOUT, Value::Null)?;
    ensure!(
        on == json!({"before": false, "saved": true})
            && off == json!({"before": true, "saved": true})
            && vertical["before"] == true
            && horizontal["before"] == false
            && chosen["before"] == false
            && framed.0 < before.0 - 100
            && after == before,
        "The sidebar layout is wrong: {on} {off} {vertical} {horizontal} {chosen} {before:?} {framed:?} {after:?}"
    );
    Ok(())
}

/// Every page of Stainless has the shared look, its own styles after it, and says what is experimental.
fn check_page_style(driver: &Driver, session: &str) -> Result<()> {
    for (address, own, experimental) in [
        ("stainless://search/", "search.css", false),
        ("stainless://vault/", "vault.css", true),
        ("stainless://sync/", "sync.css", true),
        ("stainless://vpn/", "vpn.css", true),
        ("stainless://usage/", "usage.css", false),
        ("stainless://whats-new/", "whats_new.css", false),
    ] {
        driver.post(session, "/url", json!({"url": address}))?;
        let page = driver.post(
            session,
            "/execute/sync",
            json!({"script": r#"
                const style = getComputedStyle(document.documentElement);
                return {
                    sheets: Array.from(document.styleSheets).map(sheet =>
                        [new URL(sheet.href).pathname.slice(1), sheet.cssRules.length > 0]),
                    scheme: style.colorScheme,
                    glass: getComputedStyle(document.querySelector('main')).backdropFilter !== 'none',
                    experimental: !!document.querySelector('.experimental'),
                };
            "#, "args": []}),
        )?;
        ensure!(
            page == json!({
                "sheets": [["stainless.css", true], [own, true]],
                "scheme": "dark",
                "glass": true,
                "experimental": experimental,
            }),
            "{address} does not have the look of Stainless: {page}"
        );
    }
    for theme in ["light", "dark"] {
        let saved = change_appearance(driver, session, "stainless.page_theme", json!(theme))?;
        ensure!(
            saved["saved"] == true,
            "The look of Stainless pages cannot be changed: {saved}"
        );
        driver.post(session, "/url", json!({"url": "stainless://whats-new/"}))?;
        let shown = driver.post(
            session,
            "/execute/sync",
            json!({"script": "return getComputedStyle(document.documentElement).colorScheme;", "args": []}),
        )?;
        ensure!(shown == theme, "Stainless pages are not {theme}: {shown}");
    }
    Ok(())
}

/// Every page opens from its stainless: address and shows it, also when chrome: was used.
fn check_internal_addresses(driver: &Driver, session: &str) -> Result<()> {
    for page in [
        "chrome-urls",
        "components",
        "credits",
        "extensions",
        "flags",
        "gpu",
        "management",
        "net-internals",
        "policy",
        "settings",
        "sync",
        "usage",
        "vault",
        "version",
        "vpn",
    ] {
        for scheme in ["stainless", "chrome"] {
            driver.post(
                session,
                "/url",
                json!({"url": format!("{scheme}://{page}/")}),
            )?;
            let origin = driver.post(
                session,
                "/execute/sync",
                json!({"script": "return location.origin;", "args": []}),
            )?;
            // The navigation history would name the internal address instead of the visible one.
            let target = driver.post(
                session,
                "/goog/cdp/execute",
                json!({"cmd": "Target.getTargetInfo", "params": {}}),
            )?;
            let shown = target["targetInfo"]["url"].as_str().unwrap_or_default();
            ensure!(
                origin == format!("chrome://{page}")
                    && shown.starts_with(&format!("stainless://{page}")),
                "{scheme}://{page} opened {origin} and shows {shown:?}"
            );
        }
    }
    driver.post(session, "/url", json!({"url": "stainless://chrome-urls/"}))?;
    let text = driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const done = arguments[0];
            const read = () => {
                const text = document.querySelector('chrome-urls-app')?.shadowRoot?.textContent ?? '';
                text.includes('://vault') ? done(text) : setTimeout(read, 50);
            };
            read();
        "#, "args": []}),
    )?;
    ensure!(
        text.as_str()
            .is_some_and(|text| text.contains("stainless://vault") && !text.contains("chrome://")),
        "The list of pages shows other addresses: {text}"
    );
    Ok(())
}

/// Serves HTTPS on this Mac with a certificate that nothing trusts.
fn start_tls_server(workspace: &Workspace, directory: &Path) -> Result<(ProcessGuard, u16)> {
    run(Command::new("/usr/bin/openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-days",
            "1",
            "-keyout",
        ])
        .arg(directory.join("key.pem"))
        .arg("-out")
        .arg(directory.join("cert.pem")))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    let tls_log = File::create(directory.join("tls-fixture.log"))?;
    let mut server = ProcessGuard(
        workspace
            .chromium_command("python-bin/python3")?
            .arg(workspace.root.join("tests/fixtures/https_server.py"))
            .arg("--port")
            .arg(port.to_string())
            .arg("--certificate")
            .arg(directory.join("cert.pem"))
            .arg("--key")
            .arg(directory.join("key.pem"))
            .stdout(Stdio::null())
            .stderr(Stdio::from(tls_log))
            .spawn()?,
    );
    let start = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err()
        && start.elapsed() < Duration::from_secs(10)
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    ensure!(
        server.0.try_wait()?.is_none() && TcpStream::connect(("127.0.0.1", port)).is_ok(),
        "Synthetic TLS server did not start: {}",
        fs::read_to_string(directory.join("tls-fixture.log"))?
    );
    Ok((server, port))
}

/// Tests addresses on the search page, and searches only at a synthetic SearXNG instance.
fn check_search(driver: &Driver, session: &str, fixture: &Fixture, tls_port: u16) -> Result<()> {
    let run = |script: &str| -> Result<Value> {
        driver.post(
            session,
            "/execute/async",
            json!({
                "script": format!(r#"
                    const [address, done] = arguments;
                    const $ = id => document.getElementById(id);
                    const deadline = Date.now() + 15000;
                    const until = ready => new Promise((resolve, reject) => (function check() {{
                        if (ready()) resolve();
                        else if (Date.now() > deadline) reject(new Error('Waited for ' + ready + ': ' + $('saved').textContent + $('status').textContent));
                        else setTimeout(check, 50);
                    }})());
                    (async () => {{ await until(() => document.body.dataset.ready); {script} }})()
                        .then(done, error => done({{error: String(error)}}));
                "#),
                "args": [fixture.url("")]
            }),
        )
    };
    driver.post(session, "/url", json!({"url": "stainless://search/"}))?;
    let page = run(r#"
        const said = [];
        for (const path of ['/searxng', '/searxng-html', '/other']) {
            $('searxng').value = address + path;
            $('test').click();
            await until(() => !$('test').disabled);
            said.push($('saved').textContent);
        }
        const before = document.querySelector('[data-source=searxng]').closest('li').textContent;
        const wikipedia = () => document.querySelector('[data-source=wikipedia]');
        $('searxng').value = address + '/searxng';
        $('engines').value = 'alpha, missing';
        // A change of the sources keeps what was typed.
        const box = wikipedia();
        box.click();
        await until(() => wikipedia() !== box && !wikipedia().checked);
        $('safe-search').value = '2';
        $('test').click();
        await until(() => !$('test').disabled);
        said.push($('saved').textContent);
        $('save').click();
        await until(() => $('saved').textContent === 'Saved.');
        $('add-engine').click();
        await until(() => $('saved').textContent.startsWith('Added'));
        $('add-engine').click();
        $('confirm').click();
        await until(() => $('confirm').hidden);
        return {said, before, nearby: !$('nearby').hidden};
    "#)?;
    ensure!(
        page["said"][0] == "It works: Synthetic search, version 1."
            && page["said"][1]
                .as_str()
                .is_some_and(|said| said.contains("does not give results as JSON"))
            && page["said"][2]
                .as_str()
                .is_some_and(|said| said.contains("not like a SearXNG instance"))
            && page["said"][3]
                .as_str()
                .is_some_and(|said| said.ends_with("ignores them: missing."))
            && page["before"]
                .as_str()
                .is_some_and(|before| before.contains("not set up"))
            && page["nearby"] == true,
        "The search page cannot test a SearXNG instance: {page}"
    );
    driver.post(
        session,
        "/url",
        json!({"url": "stainless://search/?q=synthetic"}),
    )?;
    let page = run(r#"
        await until(() => document.body.dataset.state === 'results');
        return {results: $('results').textContent, reports: $('reports').textContent};
    "#)?;
    ensure!(
        page["results"]
            .as_str()
            .is_some_and(|results| results.contains("Synthetic result"))
            && page["reports"]
                .as_str()
                .is_some_and(|reports| reports.contains("No answer from beta")),
        "The search page did not search at the SearXNG instance: {page}"
    );

    driver.post(
        session,
        "/url",
        json!({"url": "chrome://settings/searchEngines"}),
    )?;
    let engines = driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const done = arguments[arguments.length - 1];
            import('chrome://resources/js/cr.js').then(({sendWithPromise}) => sendWithPromise('getSearchEnginesList'))
                .then(lists => done(Object.values(lists).flat().filter(engine => engine.keyword === 'searxng')
                    .map(engine => ({url: engine.url, isDefault: engine.default}))), error => done({error: String(error)}));
        "#, "args": []}),
    )?;
    let expected = format!(
        "{}?safesearch=2&engines=alpha%2Cmissing&q=%s",
        fixture.url("/searxng/search")
    );
    ensure!(
        engines == json!([{"url": expected, "isDefault": false}]),
        "The SearXNG instance is not a search engine once: {engines}"
    );

    let tor = stainless_tor_test_server::Server::start(
        stainless_tor_test_server::Kind::WithoutPasswords,
        &[
            (&format!("{ONION_HOST}:80"), fixture.address),
            (
                &format!("{ONION_HOST}:443"),
                ([127, 0, 0, 1], tls_port).into(),
            ),
        ],
    )?;
    driver.post(session, "/url", json!({"url": "stainless://search/"}))?;
    let page = run(&format!(
        r#"
        const said = [];
        const test = async () => {{
            $('test').click();
            await until(() => !$('test').disabled);
            said.push($('saved').textContent);
        }};
        $('searxng').value = 'https://{DIRECT_HOST}/';
        await test();
        $('searxng').value = 'http://{ONION_HOST}/searxng';
        await test();
        $('tor').value = '{}';
        await test();
        // Hangs if nobody gives the connection through Tor its certificates.
        $('searxng').value = 'https://{ONION_HOST}/searxng';
        await test();
        $('searxng').value = 'http://{ONION_HOST}/searxng';
        $('save').click();
        await until(() => $('saved').textContent === 'Saved.');
        const wikipedia = () => document.querySelector('[data-source=wikipedia]');
        const box = wikipedia();
        box.click();
        await until(() => wikipedia() !== box && wikipedia().checked);
        return {{said, engine: !$('engine').hidden}};
    "#,
        tor.address
    ))?;
    ensure!(
        page["said"][0]
            .as_str()
            .is_some_and(|said| said.contains("Nothing answers"))
            && page["said"][1]
                .as_str()
                .is_some_and(|said| said.contains("needs Tor"))
            && page["said"][2]
                .as_str()
                .is_some_and(|said| said.starts_with("It works: Synthetic search"))
            && page["said"][3]
                .as_str()
                .is_some_and(|said| said.contains("does not accept the certificate"))
            && page["engine"] == false,
        "The search page cannot test an instance through Tor: {page}"
    );
    let search = || -> Result<Value> {
        driver.post(
            session,
            "/url",
            json!({"url": "stainless://search/?q=synthetic"}),
        )?;
        run(r#"
            await until(() => ['results', 'all_failed'].includes(document.body.dataset.state));
            return {
                state: document.body.dataset.state,
                sources: Object.fromEntries(Array.from($('reports').children)
                    .map(report => [report.dataset.source, report.dataset.status])),
                links: $('reports').querySelectorAll('a').length,
            };
        "#)
    };
    let page = search()?;
    ensure!(
        page == json!({
            "state": "results",
            "sources": {"wikipedia": "tor_failed", "searxng": "ok"},
            "links": 0,
        }),
        "The search did not go through Tor: {page}"
    );
    tor.stop()?;
    let page = search()?;
    ensure!(
        page["state"] == "all_failed"
            && page["sources"] == json!({"wikipedia": "tor_failed", "searxng": "tor_failed"}),
        "A search without a running Tor did not fail: {page}"
    );
    let mut asked: Vec<_> = tor.asked().into_iter().map(|asked| asked.to).collect();
    asked.sort();
    asked.dedup();
    ensure!(
        asked
            == [
                "en.wikipedia.org:443",
                "synthetic.onion:443",
                "synthetic.onion:80"
            ],
        "Tor was asked for something else: {asked:?}"
    );
    check_onion_page(driver, session, fixture)
}

/// Pages have no Tor. Whether the names were looked up is checked in the network log at the end.
fn check_onion_page(driver: &Driver, session: &str, fixture: &Fixture) -> Result<()> {
    for scheme in ["http", "https"] {
        // ChromeDriver does not report this error, so look at the page.
        let opened = driver.post(
            session,
            "/url",
            json!({"url": format!("{scheme}://page.{ONION_HOST}/")}),
        );
        let page = driver.post(
            session,
            "/execute/sync",
            json!({"script": "return document.body.innerText;", "args": []}),
        )?;
        ensure!(
            page.as_str()
                .is_some_and(|page| page.contains("works only through Tor")
                    && page.contains("ERR_BLOCKED_BY_CLIENT")),
            "The page of an onion address over {scheme} does not explain itself: {opened:?}, {page}"
        );
    }
    driver.post(session, "/url", json!({"url": fixture.url("/")}))?;
    let reached = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
                const [host, done] = arguments;
                for (const rel of ['preconnect', 'dns-prefetch']) {
                    document.head.append(Object.assign(document.createElement('link'), {rel, href: `http://${rel}.${host}/`}));
                }
                fetch(`http://fetch.${host}/`, {mode: 'no-cors'}).then(() => done(true), () => done(false));
            "#,
            "args": [ONION_HOST]
        }),
    )?;
    ensure!(
        reached == false,
        "A page reached an onion address: {reached}"
    );
    Ok(())
}

const VAULT_TITLE: &str = "Synthetic vault note";
/// A number that payment providers publish for tests.
const VAULT_CARD: &str = "4111111111111111";
const VAULT_CODE_KEY: &str = "GEZDGNBVGY3TQOJQ";
/// A CSV file with one synthetic password in an age file, made with another program.
const VAULT_AGE_FILE: &str = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCAyWDlaOFNvTklwQmNLOC9tWmgvcWFRIDEwCmVyaHhXMGU1bjZidlBkZEVYVnZXMkJWQWh1NE5MRU9XdlRRY1F2bnZPTE0KLS0tIE9aUVBtZEIxRVFTNjJmTUZVbG85MUV1dEJwSndmeEE5T2wyclk0b3RVSUEKiZs/hxLuvuZs7Q2myzpqWs3y544Xb6KagZU69nvgSY0C3ZdP96hgGkMfkJwUcUYeBap8yCV6DpWsL4ctEuvaYThF99AFlZ7y/g54+mt0iZcts3CZxxK1CvHgMa570sD+FIQynwnvnVRi9TCmeNJm9blYgQYy1Q==";
const VAULT_TEXT: &str = "MARKED-SECRET-VAULT-TEXT";
const VAULT_PASSPHRASE: &str = "synthetic smoke passphrase";

/// A certificate with its key in a PKCS#12 file, as base64.
fn synthetic_client_certificate(directory: &Path) -> Result<String> {
    let [key, certificate, file] =
        ["client.key", "client.pem", "client.p12"].map(|name| directory.join(name));
    run(Command::new("/usr/bin/openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ])
        .args(["-subj", "/CN=Synthetic certificate", "-keyout"])
        .arg(&key)
        .arg("-out")
        .arg(&certificate))?;
    run(Command::new("/usr/bin/openssl")
        .args(["pkcs12", "-export", "-passout"])
        .arg(format!("pass:{VAULT_PASSPHRASE}"))
        .arg("-inkey")
        .arg(&key)
        .arg("-in")
        .arg(&certificate)
        .arg("-out")
        .arg(&file))?;
    let encoded = output(Command::new("/usr/bin/base64").arg("-i").arg(&file))?;
    for path in [key, certificate, file] {
        fs::remove_file(path)?;
    }
    Ok(encoded.trim().to_owned())
}

/// How many sandboxed processes of the browser with this profile run the service.
fn worker_processes(service: &str, profile: &Path) -> Result<usize> {
    let profile = profile.to_str().context("The profile path is not UTF-8")?;
    Ok(
        output(Command::new("ps").args(["-axww", "-o", "command="]))?
            .lines()
            .filter(|line| line.contains(service) && line.contains(profile))
            .count(),
    )
}

/// Makes a group on a real sync server on this Mac and turns sync off again.
fn check_sync(driver: &Driver, session: &str, profile: &Path) -> Result<()> {
    let folder = tempfile::tempdir()?;
    let database = folder.path().join("sync.db");
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = format!("http://{}", listener.local_addr()?);
    let settings = stainless_sync_server::Settings {
        url: address.clone(),
        limits: Default::default(),
    };
    let store = Store::open(&database)?;
    // It ends with the smoke.
    std::thread::spawn(move || {
        if let Err(error) = stainless_sync_server::serve(store, settings, listener, None) {
            eprintln!("The sync server ended: {error:#}");
        }
    });
    let invite = || Store::open(&database)?.invite(stainless_sync_server::unix_seconds());
    let invitation = invite()?;

    let run = |what: &str, script: &str| -> Result<Value> {
        let page = driver.post(
            session,
            "/execute/async",
            json!({
                "script": format!(r#"
                    const [address, invitation, done] = arguments;
                    const $ = id => document.getElementById(id);
                    const deadline = Date.now() + 20000;
                    const state = () => document.body.dataset.state;
                    const status = () => $('status').textContent;
                    const until = ready => new Promise((resolve, reject) => (function check() {{
                        if (ready()) resolve();
                        else if (Date.now() > deadline) reject(new Error('Waited for ' + ready + ' in state ' + state() + ': ' + status() + ' ' + $('engine').textContent));
                        else setTimeout(check, 50);
                    }})());
                    const submit = form => $(form).requestSubmit();
                    (async () => {{ {script} }})().then(done, error => done({{error: String(error)}}));
                "#),
                "args": [address, invitation]
            }),
        )?;
        ensure!(page["error"].is_null(), "Sync, {what}: {page}");
        Ok(page)
    };
    let workers = || worker_processes("stainless_sync.mojom.SyncWorker", profile);
    let file = profile.join("Default/Stainless Sync");

    let bookmarked = "http://127.0.0.1:1/synced";
    synthetic_bookmarks(driver, session, SYNCED_BOOKMARK, Some(bookmarked))?;
    driver.post(session, "/url", json!({"url": "stainless://sync/"}))?;
    run(
        "opening the page",
        "await until(() => state() === 'off'); return {};",
    )?;
    ensure!(
        workers()? == 0 && !file.exists(),
        "A profile that does not sync has a sync process or file"
    );
    run(
        "making a group",
        r#"
        $('server').value = 'http://sync.example.test';
        submit('create');
        await until(() => status().includes('not the address of a server'));
        $('server').value = address;
        submit('create');
        await until(() => state() === 'confirming' && $('groups').querySelector('input'));
        return {};
    "#,
    )?;
    ensure!(
        !file.exists(),
        "The group was saved before its recovery key was confirmed"
    );
    let recovery_key = run(
        "confirming the recovery key",
        r#"
        $('invitation').value = '0'.repeat(32);
        for (const input of $('groups').querySelectorAll('input')) input.value = 'UUUU';
        submit('confirm');
        await until(() => status().includes('does not match'));
        const text = $('recovery-key').textContent;
        const key = text.split('-');
        for (const field of $('groups').querySelectorAll('label')) {
            const [group] = field.textContent.match(/\d+/);
            field.querySelector('input').value = key[group - 1].toLowerCase();
        }
        submit('confirm');
        await until(() => status().includes('The server refused'));
        $('invitation').value = invitation;
        submit('confirm');
        await until(() => document.body.dataset.engine === 'up_to_date');
        if ($('recovery-key').textContent || $('invitation').value) {
            throw new Error('The page kept the recovery key or the invitation');
        }
        return {text};
    "#,
    )?;
    ensure!(
        workers()? == 1 && file.is_file(),
        "Sync has no process of its own, or no file"
    );
    let until = |what: &str, ready: &dyn Fn() -> Result<bool>| -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ready()? {
            ensure!(Instant::now() < deadline, "Sync, waited for {what}");
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    };
    let batches = || -> Result<u32> {
        let count = output(
            Command::new("/usr/bin/sqlite3")
                .arg("-readonly")
                .arg(&database)
                .arg("SELECT count(*) FROM batches"),
        )?;
        Ok(count.trim().parse()?)
    };
    // Chromium writes this file a few seconds after a change.
    let stored = |agreed: bool| -> Result<bool> {
        let Some(file) = saved_bookmarks(profile)? else {
            return Ok(false);
        };
        Ok(
            bookmarks_bar_addresses(&file, SYNCED_BOOKMARK) == [bookmarked]
                && file["roots"]["bookmark_bar"]["meta_info"]["stainless_sync"].is_string()
                    == agreed,
        )
    };
    until("the bookmark on the server", &|| Ok(batches()? > 0))?;
    until("the bookmarks that both sides have", &|| stored(true))?;
    for data in [database.clone(), folder.path().join("sync.db-wal")] {
        let bytes = fs::read(data).unwrap_or_default();
        for text in [SYNCED_BOOKMARK, bookmarked] {
            ensure!(
                !bytes
                    .windows(text.len())
                    .any(|part| part == text.as_bytes()),
                "The sync server can read a bookmark"
            );
        }
    }
    let before = batches()?;
    synthetic_bookmarks(
        driver,
        session,
        "Stainless second synced bookmark",
        Some("http://127.0.0.1:1/second-synced"),
    )?;
    until("a new bookmark on the server", &|| Ok(batches()? > before))?;
    let before = batches()?;
    let set_font_size = |size: u32| -> Result<()> {
        driver.post(
            session,
            "/url",
            json!({"url": "chrome://settings/appearance"}),
        )?;
        let saved = driver.post(
            session,
            "/execute/async",
            json!({
                "script": r#"
                    const [size, done] = arguments;
                    chrome.settingsPrivate.setPref('webkit.webprefs.default_font_size', size)
                        .then(done, error => done(String(error)));
                "#,
                "args": [size]
            }),
        )?;
        ensure!(saved == true, "The font size was not saved: {saved}");
        Ok(())
    };
    set_font_size(17)?;
    until("a setting on the server", &|| Ok(batches()? > before))?;
    let agreed_font_size = || -> Result<Value> {
        let file: Value = serde_json::from_slice(&fs::read(profile.join("Default/Preferences"))?)?;
        Ok(file["stainless"]["sync"]["agreed_settings"]["values"]["default_font_size"].clone())
    };
    until("the settings that both sides have", &|| {
        Ok(agreed_font_size()? == "17")
    })?;
    set_font_size(16)?;
    driver.post(session, "/url", json!({"url": "stainless://vault/"}))?;
    let vault = run(
        "with the vault",
        &r#"
        await until(() => state() === 'locked');
        $('unlock-passphrase-text').value = PASSPHRASE;
        submit('unlock-passphrase');
        await until(() => state() === 'unlocked' && document.body.dataset.sharing === 'off');
        $('sharing').open = true;
        // The yes needs Touch ID.
        $('share').click();
        await until(() => status().includes('could not confirm'));
        const result = {state: document.body.dataset.sharing, off: $('stop-sharing').hidden,
            questions: [...document.querySelectorAll('.question')].filter(question => !question.hidden).length};
        $('lock').click();
        await until(() => state() === 'locked');
        return result;
    "#
        .replace("PASSPHRASE", &json!(VAULT_PASSPHRASE).to_string()),
    )?;
    ensure!(
        vault == json!({"state": "off", "off": true, "questions": 0}),
        "The vault synced without a yes: {vault}"
    );
    driver.post(session, "/url", json!({"url": "stainless://sync/"}))?;
    driver.post(session, "/refresh", json!({}))?;
    let turn_off = || {
        run(
            "turning it off",
            r#"
            await until(() => document.body.dataset.engine === 'up_to_date');
            await until(() => $('devices').textContent === 'It is the only device.');
            $('turn-off-now').click();
            await until(() => state() === 'off' && status() === 'Sync is off.');
            return {};
        "#,
        )
    };
    turn_off()?;
    ensure!(!file.exists(), "Turning sync off left its file");
    until("its process to end", &|| Ok(workers()? == 0))?;
    // The bookmarks stay.
    until("the bookmarks without sync", &|| stored(false))?;
    until("the settings without sync", &|| {
        Ok(agreed_font_size()?.is_null())
    })?;

    let delete_bookmark = || -> Result<()> {
        driver.post(session, "/url", json!({"url": "chrome://bookmarks/"}))?;
        let deleted = driver.post(
            session,
            "/execute/async",
            json!({
                "script": r#"
                    const [title, done] = arguments;
                    chrome.bookmarks.search({title})
                        .then(([node]) => chrome.bookmarks.remove(node.id))
                        .then(() => done({}), error => done({error: String(error)}));
                "#,
                "args": [SYNCED_BOOKMARK]
            }),
        )?;
        ensure!(deleted["error"].is_null(), "Cannot delete it: {deleted}");
        Ok(())
    };

    // As if this were a new Mac, and the one that made the group were lost.
    delete_bookmark()?;
    driver.post(session, "/url", json!({"url": "stainless://sync/"}))?;
    run(
        "bringing the group back",
        &r#"
        $('recover-server').value = address;
        $('recover-name').value = 'Synthetic Mac';
        $('recover-key').value = KEY.slice(1);
        submit('recover');
        await until(() => state() === 'off' && status().includes('recovery key has a typing mistake'));
        $('recover-key').value = KEY.toLowerCase();
        submit('recover');
        await until(() => status().includes('Your synced data is back'));
        await until(() => document.body.dataset.engine === 'up_to_date');
        if ($('recover-key').value) throw new Error('The page kept the recovery key');
        const devices = $('device-list').children;
        await until(() => devices.length === 1 && devices[0].innerText.startsWith('Synthetic Mac (this Mac)'));
        return {};
    "#
        .replace("KEY", &recovery_key["text"].to_string()),
    )?;
    until("the bookmark from the server", &|| stored(true))?;
    turn_off()?;

    // Now as the second device. Adding one from the page needs Touch ID.
    let mut first = Device::create(
        Folder::open(&folder.path().join("first"))?,
        Server::new(&address, None)?,
        &invite()?,
        |_| Ok(()),
    )?;
    let code = first.offer()?;
    let before = batches()?;
    run(
        "asking to join",
        &r#"
        $('join-server').value = address;
        $('name').value = 'Synthetic Mac';
        $('code').value = CODE.slice(1);
        submit('join');
        await until(() => state() === 'off' && status().includes('typing mistake'));
        $('code').value = CODE;
        submit('join');
        await until(() => state() === 'joining');
        return {};
    "#
        .replace("CODE", &json!(code.to_text().as_str()).to_string()),
    )?;
    let is_added = first.add(&code, |name| Ok(name == "Synthetic Mac"))?;
    ensure!(is_added, "The page sent another name");
    run(
        "joining",
        r#"
        await until(() => document.body.dataset.engine === 'up_to_date');
        await until(() => $('devices').textContent === '2 devices sync with each other.');
        if ($('add').getBoundingClientRect().height === 0) {
            throw new Error('The page cannot add a device');
        }
        const devices = () => [...$('device-list').children].map(item => item.innerText);
        await until(() => devices().length === 2 && devices()[1].startsWith('Synthetic Mac (this Mac)'));
        if (!devices()[0].startsWith('Device without a name')) {
            throw new Error('The page lists ' + devices());
        }
        $('new-name').value = 'Renamed Mac';
        submit('rename');
        await until(() => devices()[1].startsWith('Renamed Mac (this Mac)'));
        // Only asks here, because the yes needs Touch ID.
        const buttons = document.querySelectorAll('#device-list button');
        buttons[0].click();
        if (buttons.length !== 1 || $('removal').hidden ||
            !$('removal-question').textContent.includes('Device without a name')) {
            throw new Error('The page cannot remove a device');
        }
        $('keep-device').click();
        return {};
    "#,
    )?;
    until("the bookmarks for the other device", &|| {
        Ok(batches()? > before)
    })?;
    until("the bookmarks after joining", &|| stored(true))?;
    delete_bookmark()?;
    driver.post(session, "/url", json!({"url": "stainless://sync/"}))?;
    // It is sent after 10 seconds, in which the user can undo it.
    run(
        "restoring a deleted bookmark",
        &r#"
        const items = () => [...$('deleted-list').children];
        await until(() => items().length === 1);
        const text = items()[0].innerText;
        if (!text.startsWith(TITLE) || !text.includes('on this Mac')) {
            throw new Error('The page lists ' + text);
        }
        items()[0].querySelector('button').click();
        await until(() => items().length === 0 && !$('no-deleted').hidden);
        return {};
    "#
        .replace("TITLE", &json!(SYNCED_BOOKMARK).to_string()),
    )?;
    until("the restored bookmark", &|| stored(true))?;
    // Only two browsers can make a real conflict.
    run(
        "showing a conflict",
        r#"
        const send = chrome.send;
        const settled = [];
        const conflict = {
            id: '07', device: '0A', time: '118000000000000001', isFolder: false,
            title: '<b>Used</b>', address: 'http://127.0.0.1:1/', used: '<b>Used</b>', other: 'Lost',
            canUseOther: true, date: 1800000000000,
        };
        const conflicts = [
            {...conflict, kind: 'title'}, {...conflict, kind: 'deleted'},
            {...conflict, kind: 'folder', canUseOther: false},
        ];
        const settings = [{
            name: 'tab_sleep', label: 'Synthetic setting', usedValue: 'never', used: 'Never',
            otherValue: '1_hour', other: 'After 1 hour', device: '0A', date: conflict.date,
        }];
        const list = $('conflict-list');
        if (list.children.length || $('no-conflicts').hidden) throw new Error('There are conflicts');
        chrome.send = (name, args) => {
            if (name === 'getConflicts') cr.webUIResponse(args[0], true, conflicts);
            else if (name === 'getSettingConflicts') cr.webUIResponse(args[0], true, settings);
            else if (name === 'settleConflict' || name === 'chooseSetting') { settled.push(args.slice(1)); cr.webUIResponse(args[0], true, null); }
            else send.call(chrome, name, args);
        };
        try {
            cr.webUIListenerCallback('sync-changed');
            await until(() => list.children.length === 4 && !$('conflicts').hidden);
            const buttons = [...list.querySelectorAll('button')].map(button => button.textContent);
            const expected = ['Keep what is in use', 'Use the other', 'Keep it', 'Delete it', 'Keep what is in use',
                'Keep what is in use', 'Use the other'];
            const text = list.children[0].innerText;
            if (String(buttons) !== String(expected) || !text.startsWith('<b>Used</b>') || !text.includes('Lost') ||
                !text.includes('a device that was removed')) {
                throw new Error('The page shows ' + list.innerText);
            }
            list.querySelectorAll('button')[1].click();
            await until(() => settled.length === 1);
            if (JSON.stringify(settled[0]) !== JSON.stringify(['07', '0A', conflict.time, true])) {
                throw new Error('The page sent ' + JSON.stringify(settled));
            }
            const setting = list.children[3];
            if (!setting.innerText.startsWith('Synthetic setting') || !setting.innerText.includes('After 1 hour')) {
                throw new Error('The page shows ' + setting.innerText);
            }
            setting.querySelectorAll('button')[1].click();
            await until(() => settled.length === 2);
            if (String(settled[1]) !== 'tab_sleep,1_hour') {
                throw new Error('The page sent ' + JSON.stringify(settled));
            }
        } finally {
            chrome.send = send;
        }
        return {};
    "#,
    )?;
    // The client cannot read bookmarks, so it cannot use its own command here.
    let own = first.id();
    drop(first);
    let state = Folder::open(&folder.path().join("first"))?.load()?;
    let (keys, group) = (state.keys()?, state.group()?);
    let (browser, _) = group
        .members()
        .find(|(member, _)| member.role == Role::Device && member.id() != own)
        .context("The browser is not in the group")?;
    let removal = group.next_entry(
        &keys,
        &GroupKeys::unlock(&group, &keys)?,
        &Change {
            remove_devices: &[(browser.id(), 0)],
            ..Change::default()
        },
        stainless_sync_server::unix_seconds(),
    )?;
    Server::new(&address, None)?
        .request(&keys, Method::POST, "/v1/entries", removal.to_bytes())?
        .done()?;
    run(
        "being removed",
        r#"
        await until(() => document.body.dataset.engine === 'removed');
        await until(() => $('engine').textContent === 'Another device removed this Mac.');
        return {};
    "#,
    )?;
    until("the bookmarks after being removed", &|| stored(true))?;
    run(
        "leaving",
        "$('turn-off-now').click(); await until(() => state() === 'off'); return {};",
    )?;
    until("its process to end again", &|| Ok(workers()? == 0))
}

/// Creates a vault and uses it on its own page. macOS cannot ask for the user here, so everything that
/// needs a prompt must be refused.
fn check_vault(
    driver: &Driver,
    session: &str,
    profile: &Path,
    downloads: &Path,
    site: &str,
) -> Result<()> {
    let certificate = synthetic_client_certificate(downloads)?;
    let run = |what: &str, script: &str| -> Result<Value> {
        let page = driver.post(
            session,
            "/execute/async",
            json!({
                "script": format!(r#"
                    const [title, text, passphrase, site, codeKey, ageFile, cardNumber, certificate, done] = arguments;
                    const $ = id => document.getElementById(id);
                    const deadline = Date.now() + 20000;
                    const state = () => document.body.dataset.state;
                    const status = () => $('status').textContent;
                    const until = ready => new Promise((resolve, reject) => (function check() {{
                        if (ready()) resolve();
                        else if (Date.now() > deadline) reject(new Error('Waited for ' + ready + ' in state ' + state() + ': ' + status()));
                        else setTimeout(check, 50);
                    }})());
                    const submit = form => $(form).requestSubmit();
                    (async () => {{ {script} }})().then(done, error => done({{error: String(error)}}));
                "#),
                "args": [VAULT_TITLE, VAULT_TEXT, VAULT_PASSPHRASE, site, VAULT_CODE_KEY, VAULT_AGE_FILE, VAULT_CARD, certificate]
            }),
        )?;
        ensure!(page["error"].is_null(), "Vault, {what}: {page}");
        Ok(page)
    };
    let workers = || worker_processes("stainless_vault.mojom.VaultWorker", profile);
    let file = profile.join("Default/Stainless Vault");

    driver.post(session, "/url", json!({"url": "stainless://vault/"}))?;
    run(
        "creating",
        r#"
        await until(() => state() === 'none');
        $('passphrase').value = passphrase;
        $('passphrase-again').value = passphrase;
        $('create-recovery-kind').value = '2of3';
        submit('create');
        await until(() => $('groups').querySelector('input'));
        return {};
    "#,
    )?;
    ensure!(
        !file.exists(),
        "The vault was saved before its recovery key was confirmed"
    );
    ensure!(workers()? == 1, "The vault has no process of its own");
    let created = run(
        "confirming the recovery key",
        r#"
        // Kept in the page for the next steps.
        window.parts = [...$('recovery-key').querySelectorAll('div')].map(part => part.textContent);
        const key = parts.map(part => part.split('-'));
        const fields = [...$('groups').querySelectorAll('label')];
        submit('confirm');
        await until(() => status().includes('does not match'));
        for (const field of fields) {
            const [part, group] = field.textContent.match(/\d+/g);
            field.querySelector('input').value = key[part - 1][group - 1].toLowerCase();
        }
        submit('confirm');
        await until(() => state() === 'unlocked');
        $('new-note').click();
        $('title').value = title;
        $('text').value = text;
        submit('editor');
        await until(() => $('items').children.length === 1);
        $('items').querySelector('button').click();
        await until(() => status().includes('could not confirm'));
        $('new-password').click();
        $('sites').value = 'http://vault.example.test';
        $('username').value = 'synthetic-user';
        $('password').value = text;
        const passwordShown = () => $('password').type === 'text';
        if ($('show-password').hidden || passwordShown()) throw new Error('A new password cannot be shown, or is at once');
        $('show-password').click();
        if (!passwordShown() || $('show-password').textContent !== 'Hide password') throw new Error('The new password is not shown');
        $('show-password').click();
        if (passwordShown()) throw new Error('The new password is not hidden again');
        submit('password-editor');
        await until(() => status().includes('need HTTPS'));
        $('sites').value = 'vault.example.test/login\n' + site;
        $('code-key').value = 'not a key';
        submit('password-editor');
        await until(() => status().includes('not a key for one-time codes'));
        $('code-key').value = codeKey;
        submit('password-editor');
        await until(() => $('items').children.length === 2);
        const saved = [...$('items').children].find(item => item.textContent.includes('synthetic-user'));
        [...saved.querySelectorAll('button')].find(button => button.textContent === 'Copy code').click();
        await until(() => status().includes('could not confirm'));
        saved.querySelector('button').click();
        const sites = $('sites').value.split('\n');
        // Nothing shows a saved password, also not the browser when it is asked directly.
        const {sendWithPromise} = await import('chrome://resources/js/cr.js');
        const revealed = await sendWithPromise('reveal', saved.dataset.id, 'password');
        if (!$('show-password').hidden || passwordShown() || $('password').value || revealed.result !== 'failed' || revealed.text) {
          throw new Error('A saved password can be shown: ' + revealed.result);
        }
        const found = text => {
            $('search').value = text;
            $('search').dispatchEvent(new Event('input'));
            return [...$('items').children].filter(item => item.checkVisibility()).length;
        };
        const counts = ['SYNTHETIC-usér', 'vault.example login', title, 'login ' + title, ''].map(found);
        if (counts.join() !== '1,1,1,0,2') throw new Error('The search finds ' + counts);
        $('new-token').click();
        $('token-title').value = 'Synthetic token';
        $('token').value = text;
        submit('token-editor');
        await until(() => $('items').children.length === 3);
        const token = [...$('items').children].find(item => item.textContent.includes('Synthetic token'));
        // Without the user nothing gets onto the clipboard.
        [...token.querySelectorAll('button')].find(button => button.textContent === 'Copy').click();
        await until(() => status().includes('could not confirm'));
        $('import').open = true;
        await until(() => $('import-summary').textContent.includes('no saved passwords'));
        if (!$('import-now').hidden || !$('delete-imported').hidden) {
          throw new Error('The import offers something without saved passwords');
        }
        $('import-file').open = true;
        const choose = text => {
            const files = new DataTransfer();
            files.items.add(new File([text], 'synthetic.csv'));
            $('file').files = files.files;
            $('file').dispatchEvent(new Event('change'));
        };
        choose('not a list');
        await until(() => status().includes('cannot read that file'));
        choose('name,url,username,password\nFrom a file,https://csv.example.test,csv-user,' + text + '\nOld,http://csv.example.test,csv-user,x\n');
        await until(() => $('file-summary').textContent.includes('1 new, 0 already in the vault, 1 cannot'));
        $('import-file-now').click();
        await until(() => $('items').children.length === 4 && !$('delete-file').hidden);
        const keyPair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign']);
        const base64url = bytes => new Uint8Array(bytes).toBase64({alphabet: 'base64url', omitPadding: true});
        choose(JSON.stringify({version: {major: 1, minor: 0}, accounts: [{items: [{title: 'Synthetic passkey', credentials: [{
            type: 'passkey', rpId: 'passkey.example.test', username: 'passkey-user', userDisplayName: '', userHandle: 'AQ',
            credentialId: 'AQIDBAUGBwgJCgsMDQ4PEA', key: base64url(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey))}]}]}]}));
        await until(() => $('file-summary').textContent.includes('1 new, 0 already in the vault'));
        $('import-file-now').click();
        await until(() => $('items').children.length === 5);
        const passkey = [...$('items').children].find(item => item.textContent.includes('Synthetic passkey'));
        // Nothing can be opened or copied.
        if (!passkey.textContent.includes('Passkey for passkey.example.test, passkey-user') || passkey.querySelectorAll('button').length !== 1) {
          throw new Error('The passkey is shown as ' + passkey.textContent);
        }
        $('new-card').click();
        await until(() => !$('card-editor').hidden);
        $('card-title').value = 'Synthetic card';
        $('card-number').value = cardNumber.replace(/1$/, '2');
        submit('card-editor');
        await until(() => status().includes('not the number of a card'));
        $('card-number').value = cardNumber;
        $('card-name').value = 'Synthetic User';
        $('card-expiry').value = '2030-01';
        submit('card-editor');
        await until(() => $('items').children.length === 6);
        const card = [...$('items').children].find(item => item.textContent.includes('Synthetic card'));
        if (!card.textContent.includes('ends in 1111') || card.textContent.includes(cardNumber)) {
          throw new Error('The card is shown as ' + card.textContent);
        }
        // Only the number needs the user.
        card.querySelector('button').click();
        await until(() => $('card-name').value === 'Synthetic User' && $('card-expiry').value === '2030-01');
        $('show-card-number').click();
        await until(() => status().includes('could not confirm'));
        $('new-address').click();
        await until(() => !$('address-editor').hidden);
        const countries = [...$('address-country').options].map(option => option.value);
        if (countries.length < 200 || !countries.includes('IT') || countries.includes('SU')) {
          throw new Error('There are ' + countries.length + ' countries');
        }
        $('address-title').value = 'Synthetic home';
        $('address-email').value = '**@you.example';
        if ($('address-email').checkValidity()) throw new Error('An email alias has two asterisks');
        $('address-email').value = '*@you.example';
        if (!$('address-email').checkValidity()) throw new Error('The page refuses an email alias');
        $('address-street').value = text;
        $('address-country').value = 'IT';
        submit('address-editor');
        await until(() => $('items').children.length === 7);
        const home = [...$('items').children].find(item => item.textContent.includes('Synthetic home'));
        home.querySelector('button').click();
        await until(() => $('address-street').value === text && $('address-country').value === 'IT' && $('address-email').value === '*@you.example');
        $('new-ssh-key').click();
        $('ssh-key-title').value = 'Synthetic server';
        $('ssh-key-comment').value = 'synthetic@example.test';
        submit('ssh-key-editor');
        await until(() => $('items').children.length === 8);
        const sshKey = [...$('items').children].find(item => item.textContent.includes('Synthetic server'));
        sshKey.querySelector('button').click();
        await until(() => /^ssh-ed25519 AAAA\S+ synthetic@example\.test$/.test($('ssh-key-public').value));
        if ($('ssh-agent-on').checked) throw new Error('The SSH agent is on');
        $('ssh-agent-on').click();
        await until(() => !$('ssh-agent-setup').hidden && $('ssh-agent-config').textContent.includes('/Default/SSH Agent"'));
        choose(Uint8Array.fromBase64(certificate));
        await until(() => !$('open-file').hidden);
        $('file-passphrase').value = 'another passphrase';
        submit('open-file');
        await until(() => status().includes('does not open the file'));
        $('file-passphrase').value = passphrase;
        submit('open-file');
        await until(() => $('file-summary').textContent.includes('1 new, 0 already in the vault'));
        $('import-file-now').click();
        await until(() => $('items').children.length === 9);
        const signIn = [...$('items').children].find(item => item.textContent.includes('Synthetic certificate'));
        // Nothing can be opened or copied.
        if (!signIn.textContent.includes('Client certificate') || signIn.querySelectorAll('button').length !== 1) {
          throw new Error('The certificate is shown as ' + signIn.textContent);
        }
        // Both passwords are the same. Breach checks are off, so nothing is sent.
        $('check').open = true;
        $('check-now').click();
        await until(() => $('check-list').children.length === 2 && !$('check-now').disabled);
        if ($('check-summary').textContent !== 'Of 2 passwords, 2 are used more than once and 0 are easy to guess.' ||
            !$('check-breaches').textContent.includes('nothing was sent') || $('check-settings').hidden) {
          throw new Error('The password check says ' + $('check-summary').textContent + $('check-breaches').textContent);
        }
        $('check-list').querySelector('button').click();
        if ($('password-editor').hidden) throw new Error('The password check does not open the item');
        const encoded = Uint8Array.fromBase64(ageFile);
        choose(encoded);
        await until(() => !$('open-file').hidden);
        $('file-passphrase').value = 'another passphrase';
        submit('open-file');
        await until(() => status().includes('does not open the file'));
        $('file-passphrase').value = 'synthetic file passphrase';
        submit('open-file');
        await until(() => $('file-list').textContent.includes('From an export, age-user'));
        $('export').open = true;
        $('export-passphrase').value = 'synthetic file passphrase';
        $('export-passphrase-again').value = 'synthetic file passphrase';
        submit('export-form');
        await until(() => status().includes('could not confirm'));
        // Without the user there is no export. This is how the page would save one.
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([encoded], {type: 'application/octet-stream'}));
        link.download = 'synthetic vault.age';
        link.click();
        const refused = $('editor').hidden && !$('password').value && !$('code-key').value && !$('card-number').value && !document.body.innerText.includes(text);
        $('lock').click();
        await until(() => state() === 'locked');
        return {groups: key.map(part => part.length), refused, sites, forgotten: $('items').children.length === 0 && !$('recovery-key').textContent && !$('sites').value && !$('address-street').value && !$('file').files.length && !$('export-passphrase').value && !$('file-list').children.length && !$('check-list').children.length,
            remote: performance.getEntriesByType('resource').map(entry => entry.name).filter(name => /^https?:/.test(name))};
    "#,
    )?;
    ensure!(
        created
            == json!({"groups": [16, 16, 16], "refused": true, "sites": ["https://vault.example.test", site],
                "forgotten": true, "remote": []}),
        "The vault page is wrong: {created}"
    );
    ensure!(
        wait_for_file(&downloads.join("synthetic vault.age")),
        "The vault page could not save a file"
    );
    // The SSH agent refuses to list keys now, but still answers.
    let mut agent = UnixStream::connect(profile.join("Default").join("SSH Agent"))
        .context("The SSH agent has no socket")?;
    agent.set_read_timeout(Some(Duration::from_secs(5)))?;
    agent.write_all(&[0, 0, 0, 1, 11])?;
    let mut answer = [0; 5];
    agent.read_exact(&mut answer)?;
    ensure!(
        answer == [0, 0, 0, 1, 5],
        "The SSH agent of a locked vault answered {answer:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while workers()? != 0 {
        ensure!(
            Instant::now() < deadline,
            "The vault's process is still there after locking"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    run(
        "unlocking",
        r#"
        if (!$('unlock-enclave').hidden) {
            $('unlock-enclave').click();
            await until(() => status().includes('could not confirm'));
        }
        const unlock = secret => {
            $('unlock-passphrase-text').value = secret;
            submit('unlock-passphrase');
        };
        unlock('not the passphrase');
        await until(() => status().includes('did not open'));
        const recover = secret => {
            $('unlock-recovery-text').value = secret;
            submit('unlock-recovery');
        };
        recover(parts[0].slice(1));
        await until(() => status().includes('typing mistake'));
        recover(parts[1]);
        await until(() => status().includes('not enough parts'));
        recover(parts[2] + '\n' + parts[0]);
        await until(() => state() === 'unlocked');
        const forgotten = !$('unlock-recovery-text').value;
        $('lock').click();
        await until(() => forgotten && state() === 'locked');
        unlock(passphrase);
        await until(() => state() === 'unlocked');
        return {};
    "#,
    )?;
    // A site with a password in the open vault gets nothing by itself.
    driver.post(session, "/url", json!({"url": format!("{site}/")}))?;
    let form = driver.post(
        session,
        "/execute/async",
        json!({"script": r#"
            const done = arguments[0];
            const form = document.createElement('form');
            form.innerHTML = '<input autocomplete="username"><input type="password" autocomplete="current-password"><input autocomplete="one-time-code">';
            document.body.append(form);
            setTimeout(() => done([...form.elements].map(field => field.value || field.matches(':autofill'))), 2000);
        "#, "args": []}),
    )?;
    ensure!(
        form == json!([false, false, false]),
        "The vault filled a form without the user: {form}"
    );
    driver.post(session, "/url", json!({"url": "stainless://vault/"}))?;
    let unlocked = run(
        "using it again",
        r#"
        await until(() => state() === 'unlocked' && $('items').children.length === 9);
        $('lock-after').value = '60';
        $('lock-after').dispatchEvent(new Event('change'));
        const inIncognito = $('fill-incognito').checked;
        $('fill-incognito').click();
        $('new-recovery').click();
        await until(() => status().includes('could not confirm'));
        const titles = [...$('items').querySelectorAll('span')].map(row => row.textContent);
        $('delete-text').value = 'delete';
        submit('delete-form');
        await until(() => status().includes('could not confirm'));
        $('lock').click();
        await until(() => state() === 'locked');
        return {titles, lockAfter: $('lock-after').value, inIncognito, cannotSync: $('sharing').hidden};
    "#,
    )?;
    ensure!(
        unlocked
            == json!({"titles": ["From a file", "Synthetic card", "Synthetic certificate", "Synthetic home", "Synthetic passkey", "Synthetic server", "Synthetic token", VAULT_TITLE, "vault.example.test"], "lockAfter": "60", "inIncognito": false, "cannotSync": true}),
        "The vault lost an item or a setting: {unlocked}"
    );
    Ok(())
}

/// Nothing of the vault may be readable in the profile after the browser quit.
fn check_vault_storage(profile: &Path) -> Result<()> {
    let preferences: Value =
        serde_json::from_slice(&fs::read(profile.join("Default/Preferences"))?)?;
    ensure!(
        preferences["stainless"]["vault"]["lock_after_minutes"] == 60,
        "The profile does not have the chosen lock time"
    );
    ensure!(
        preferences["stainless"]["vault"]["fill_incognito"] == true,
        "The profile did not keep that Incognito may fill from the vault"
    );
    ensure!(
        profile.join("Default/Stainless Vault").is_file(),
        "The vault file is missing"
    );
    let mut folders = vec![profile.to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                folders.push(entry.path());
            } else if entry.file_type()?.is_file() {
                // Both encodings are valid UTF-8, because the marks are ASCII.
                let bytes = fs::read(entry.path())?;
                let content = String::from_utf8_lossy(&bytes);
                for marked in [
                    VAULT_TITLE,
                    VAULT_TEXT,
                    VAULT_PASSPHRASE,
                    VAULT_CODE_KEY,
                    VAULT_CARD,
                ] {
                    let utf16: String = marked.chars().flat_map(|letter| [letter, '\0']).collect();
                    ensure!(
                        !content.contains(marked) && !content.contains(&utf16),
                        "{} contains a part of the vault",
                        entry.path().display()
                    );
                }
            }
        }
    }
    Ok(())
}

fn check_settings_ui(driver: &Driver, session: &str) -> Result<()> {
    driver.post(
        session,
        "/url",
        json!({"url": "stainless://settings/people"}),
    )?;
    let result = driver.post(
        session,
        "/execute/async",
        json!({
            "script": include_str!("../../../tests/fixtures/settings_ui.js"),
            "args": []
        }),
    )?;
    ensure!(
        result["canonical_settings_origin"] == true
            && result["removed_settings_search"] == true
            && result["retained_local_settings"] == true
            && result["repeatable_import_ui_with_synthetic_backend"] == true,
        "Settings routing/search/local-function checks failed: {result}"
    );
    driver.post(session, "/url", json!({"url": "chrome://extensions/"}))?;
    let extensions = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            async function check() {
                const toolbar = document.querySelector('extensions-manager')
                    ?.shadowRoot?.querySelector('extensions-toolbar');
                if (toolbar?.shadowRoot?.querySelector('#loadUnpacked')) {
                    try {
                        await chrome.developerPrivate.autoUpdate();
                        done({error: 'Removed extension updater reported success'});
                    } catch (error) {
                        done({
                            removed: !toolbar.shadowRoot.querySelector('#updateNow'),
                            localControls: !!toolbar.shadowRoot.querySelector('#packExtensions'),
                            backendDenied: String(error).includes('unavailable in Stainless')
                        });
                    }
                } else if (Date.now() >= deadline) {
                    done({error: 'Extension settings did not load'});
                } else {
                    setTimeout(check, 100);
                }
            }
            check();
        "#,
            "args": []
        }),
    )?;
    ensure!(
        extensions["removed"] == true
            && extensions["localControls"] == true
            && extensions["backendDenied"] == true,
        "Extension settings removal weakened local controls or backend denial: {extensions}"
    );
    Ok(())
}

/// Rules that managed Incognito and Guest share, and what they do on real pages.
fn check_private_mode(
    driver: &Driver,
    session: &str,
    policies: &Value,
    fixture: &Fixture,
    tls_port: u16,
) -> Result<()> {
    for (name, value) in [
        ("IncognitoModeAvailability", json!(2)),
        ("BrowserAddPersonEnabled", json!(false)),
        ("PasswordManagerEnabled", json!(false)),
        ("BackgroundModeEnabled", json!(false)),
        ("ExtensionInstallBlocklist", json!(["*"])),
        ("HttpsOnlyMode", json!("force_enabled")),
        ("SSLErrorOverrideAllowed", json!(false)),
        ("DefaultInsecureContentSetting", json!(2)),
    ] {
        validate_builtin_policy(name, &policies[name], &value)?;
    }
    let plain = format!(
        "http://{BLOCKER_TEST_HOST}:{}/normal",
        fixture.address.port()
    );
    // Chromium asks in a native dialog over an empty error page, which scripts cannot see.
    let page = open_warning(driver, session, &plain)?;
    ensure!(
        page["address"] == "chrome-error://chromewebdata/" && page["text"] == "",
        "A private mode opened an unencrypted site without asking: {page}"
    );
    check_certificate_warning(driver, session, tls_port, false)
}

/// Opens an address that may fail to load, and describes the warning page shown for it.
fn open_warning(driver: &Driver, session: &str, url: &str) -> Result<Value> {
    // ChromeDriver reports a certificate error for the navigation; the page is still shown.
    let response: Value = driver
        .client
        .post(format!("{}/session/{session}/url", driver.endpoint))
        .json(&json!({"url": url}))
        .send()?
        .json()?;
    let mut page = driver.post(
        session,
        "/execute/sync",
        json!({
            "script": r#"
                const link = document.querySelector('#proceed-link');
                const button = document.querySelector('#proceed-button');
                return {
                    warning: !!document.querySelector('#main-message'),
                    canProceed: [link, button].some(e =>
                        e && e.textContent.trim() !== '' && !e.classList.contains('hidden')),
                    errorCode: document.querySelector('#error-code')?.textContent.trim() ?? '',
                    address: location.href,
                    text: document.body?.innerText.slice(0, 200) ?? '',
                };
            "#,
            "args": []
        }),
    )?;
    page["navigation"] = response["value"]["error"].clone();
    Ok(page)
}

/// A self-signed certificate is always refused; only Standard offers to continue.
fn check_certificate_warning(
    driver: &Driver,
    session: &str,
    tls_port: u16,
    can_proceed: bool,
) -> Result<()> {
    let page = open_warning(driver, session, &format!("https://localhost:{tls_port}/"))?;
    ensure!(
        page["warning"] == true
            && page["errorCode"]
                .as_str()
                .is_some_and(|code| code.eq_ignore_ascii_case("net::ERR_CERT_AUTHORITY_INVALID"))
            && page["canProceed"] == can_proceed,
        "Wrong warning for a self-signed certificate, expected canProceed {can_proceed}: {page}"
    );
    Ok(())
}

/// Allows a site to use the camera, finds it in the list, and removes it there.
fn check_permission_list(driver: &Driver, session: &str) -> Result<()> {
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://settings/content/permissionList"}),
    )?;
    let result = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            const find = (root, name) => {
                for (const element of root.querySelectorAll('*')) {
                    if (element.localName === name) return element;
                    const inner = element.shadowRoot && find(element.shadowRoot, name);
                    if (inner) return inner;
                }
                return null;
            };
            const rows = () => [...find(document, 'settings-permission-list-page')
                ?.shadowRoot?.querySelectorAll('.grant') ?? []];
            const isEmpty = () => find(document, 'settings-permission-list-page')
                ?.shadowRoot?.querySelector('#empty')?.hidden === false;
            async function until(condition, step) {
                while (!condition()) {
                    if (Date.now() > deadline) throw new Error(`Timed out: ${step}`);
                    await new Promise(resolve => setTimeout(resolve, 100));
                }
            }
            (async () => {
                await until(isEmpty, 'empty list');
                chrome.send('setCategoryPermissionForPattern',
                    ['https://camera.example.com:443', '*', 'media-stream-camera', 'allow', false]);
                history.pushState({}, '', '/content');
                window.dispatchEvent(new PopStateEvent('popstate'));
                history.pushState({}, '', '/content/permissionList');
                window.dispatchEvent(new PopStateEvent('popstate'));
                await until(() => rows().length === 1, 'allowed camera');
                const row = rows()[0];
                const text = name => row.querySelector(name).textContent.trim();
                const listed = {
                    site: text('.site'), permission: text('.permission'), details: text('.details'),
                };
                row.querySelector('cr-button').click();
                await until(isEmpty, 'removed camera');
                done(listed);
            })().catch(error => done({error: String(error)}));
        "#,
            "args": []
        }),
    )?;
    ensure!(
        result["site"] == "camera.example.com"
            && result["permission"]
                .as_str()
                .is_some_and(|text| text.eq_ignore_ascii_case("camera"))
            && result["details"]
                .as_str()
                .is_some_and(|text| text.starts_with("Allowed ")),
        "The list of allowed permissions is wrong: {result}"
    );
    Ok(())
}

/// Opens the downloads page and returns the newest entry once `ready`, a script condition on
/// `item`, holds.
fn newest_download(driver: &Driver, session: &str, ready: &str) -> Result<Value> {
    driver.post(session, "/url", json!({"url": "chrome://downloads/"}))?;
    let script = format!(
        r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            function check() {{
                const item = document.querySelector('downloads-manager')
                    ?.shadowRoot?.querySelector('downloads-item')?.shadowRoot;
                const shown = selector => {{
                    const element = item?.querySelector(selector);
                    return Boolean(element && !element.hidden);
                }};
                if (item && ({ready})) {{
                    done({{
                        held: shown('#save-dangerous'),
                        checksum: item.querySelector('#sha256').textContent.trim(),
                        menu: item.querySelector('#more-actions'),
                        keep: item.querySelector('#save-dangerous')
                    }});
                }} else if (Date.now() > deadline) {{
                    done({{error: 'The downloads page did not show the download', page: item?.textContent.replace(/\s+/g, ' ').slice(0, 1000) ?? null}});
                }} else {{
                    setTimeout(check, 100);
                }}
            }}
            check();
        "#
    );
    let item = driver.post(
        session,
        "/execute/async",
        json!({"script": script, "args": []}),
    )?;
    ensure!(item["error"].is_null(), "{item}");
    Ok(item)
}

/// Clicks an element that a script returned, as a user would.
fn click(driver: &Driver, session: &str, element: &Value) -> Result<()> {
    let id = element
        .as_object()
        .and_then(|reference| reference.values().next())
        .and_then(Value::as_str)
        .with_context(|| format!("Not an element: {element}"))?;
    driver.post(session, &format!("/element/{id}/click"), json!({}))?;
    Ok(())
}

fn wait_for_file(path: &Path) -> bool {
    let start = Instant::now();
    while !path.exists() && start.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(100));
    }
    path.exists()
}

/// A script opened from the address bar is the case that Chromium lets through unasked.
fn check_held_download(
    driver: &Driver,
    session: &str,
    fixture: &Fixture,
    downloads: &Path,
) -> Result<()> {
    // Under any other behavior the driver itself vouches for every download.
    driver.post(
        session,
        "/goog/cdp/execute",
        json!({"cmd": "Browser.setDownloadBehavior", "params": {"behavior": "default"}}),
    )?;
    let download = || {
        driver.post(
            session,
            "/goog/cdp/execute",
            json!({"cmd": "Page.navigate", "params": {
                "url": fixture.url("/script"), "transitionType": "address_bar"
            }}),
        )
    };
    let checksum = stainless_release::sha256_reader(HELD_DOWNLOAD.as_bytes())?;
    let kept = downloads.join("fixture.command");

    download()?;
    let item = newest_download(
        driver,
        session,
        "shown('#save-dangerous') && shown('#sha256')",
    )?;
    ensure!(
        !kept.exists(),
        "A script was saved under its own name before the user kept it"
    );
    ensure!(
        item["checksum"]
            .as_str()
            .is_some_and(|text| text.ends_with(&checksum)),
        "The downloads page shows the wrong checksum: {item}"
    );
    click(driver, session, &item["menu"])?;
    click(driver, session, &item["keep"])?;
    ensure!(
        wait_for_file(&kept),
        "Keeping a held download did not save it"
    );
    ensure!(
        fs::read(&kept)? == HELD_DOWNLOAD.as_bytes(),
        "The kept download has other contents"
    );

    set_hold_risky_downloads(driver, session, false)?;
    download()?;
    ensure!(
        wait_for_file(&downloads.join("fixture (1).command")),
        "A script was held although the setting is off"
    );
    set_hold_risky_downloads(driver, session, true)
}

/// Flips the switch in Settings > Downloads.
fn set_hold_risky_downloads(driver: &Driver, session: &str, on: bool) -> Result<()> {
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://settings/downloads"}),
    )?;
    let result = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
                const [on, done] = arguments;
                const deadline = Date.now() + 15000;
                function roots(root) {
                    return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
                }
                async function check() {
                    const toggle = roots(document).map(r => r.querySelector('#holdRiskyDownloads')).find(Boolean);
                    if (toggle?.pref && toggle.checked !== on) {
                        toggle.click();
                    }
                    const pref = await chrome.settingsPrivate.getPref('stainless.hold_risky_downloads');
                    if (toggle && pref.value === on) {
                        done(true);
                    } else if (Date.now() > deadline) {
                        done({error: 'The setting did not change', toggle: Boolean(toggle), value: pref.value});
                    } else {
                        setTimeout(check, 100);
                    }
                }
                check();
            "#,
            "args": [on]
        }),
    )?;
    ensure!(result == true, "Setting for risky downloads: {result}");
    Ok(())
}

/// Chooses a proxy in Settings > Proxy and VPN. `own` is the port of an HTTP proxy on this Mac.
fn choose_proxy(driver: &Driver, session: &str, own: Option<u16>) -> Result<()> {
    driver.post(session, "/url", json!({"url": "chrome://settings/proxy"}))?;
    let result = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
                const [port, done] = arguments;
                const deadline = Date.now() + 15000;
                let chosen = false;
                let saved = false;
                function roots(root) {
                    return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
                }
                function check() {
                    const page = roots(document).map(r => r.querySelector('stainless-proxy-settings')).find(Boolean);
                    const find = selector => page?.shadowRoot?.querySelector(selector);
                    const kind = find('#kind');
                    if (!chosen && kind && !kind.disabled) {
                        kind.value = port ? 'http' : 'system';
                        kind.dispatchEvent(new Event('change'));
                        chosen = true;
                    } else if (chosen && port && !saved && !find('#own').hidden) {
                        find('#host').value = '127.0.0.1';
                        find('#port').value = String(port);
                        find('#save').click();
                        saved = true;
                    } else if (chosen && !find('#status').hidden) {
                        done(find('#status').textContent.trim());
                        return;
                    }
                    if (Date.now() > deadline) {
                        done({error: 'The proxy setting did not respond', page: Boolean(page), chosen, saved});
                    } else {
                        setTimeout(check, 100);
                    }
                }
                check();
            "#,
            "args": [own]
        }),
    )?;
    ensure!(
        result == "Saved. New connections use this setting.",
        "Choosing a proxy: {result}"
    );
    Ok(())
}

/// The fixture doubles as an HTTP proxy: it answers any address it is asked for.
fn check_proxy_choice(driver: &Driver, session: &str, fixture: &Fixture) -> Result<()> {
    let port = fixture.address.port();
    let open = |host: &str| {
        driver.post(
            session,
            "/url",
            json!({"url": format!("http://{host}:{port}/proxy")}),
        )
    };

    choose_proxy(driver, session, Some(port))?;
    open(PROXY_ONLY_HOST).context("The proxy did not look up the name of the site")?;
    ensure!(
        current_title(driver, session) == "Stainless synthetic fixture",
        "The page did not come through the proxy"
    );

    let unused = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    choose_proxy(driver, session, Some(unused))?;
    let result = open(BLOCKER_TEST_HOST);
    ensure!(
        result
            .as_ref()
            .is_err_and(|error| error.to_string().contains("ERR_PROXY_CONNECTION_FAILED")),
        "A page loaded although the proxy is down: {result:?}"
    );

    choose_proxy(driver, session, None)?;
    open(BLOCKER_TEST_HOST).context("Pages do not load again without the proxy")?;
    Ok(())
}

/// Saves firewall rules in Settings > Firewall. Returns what trying `url` there says.
fn set_firewall(driver: &Driver, session: &str, rules: &str, url: &str) -> Result<String> {
    driver.post(
        session,
        "/url",
        json!({"url": "chrome://settings/firewall"}),
    )?;
    let result = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
                const [rules, url, done] = arguments;
                function roots(root) {
                    return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
                }
                async function until(step, get) {
                    const deadline = Date.now() + 15000;
                    while (Date.now() < deadline) {
                        const value = get();
                        if (value) return value;
                        await new Promise(resolve => setTimeout(resolve, 100));
                    }
                    throw new Error('No response: ' + step);
                }
                async function run() {
                    const page = await until('page', () => roots(document).map(r => r.querySelector('stainless-firewall-settings')).find(Boolean));
                    const find = selector => page.shadowRoot.querySelector(selector);
                    const text = selector => find(selector).textContent.trim();
                    await until('rules', () => find('#rules'));
                    // The page fills in the saved rules once.
                    await new Promise(resolve => setTimeout(resolve, 500));
                    find('#rules').value = rules;
                    await until('save button', () => !find('#save').disabled);
                    find('#testUrl').value = url;
                    find('#testButton').click();
                    const tried = await until('try', () => text('#testResult'));
                    find('#save').click();
                    return {saved: await until('save', () => text('#status')), tried};
                }
                run().then(done, error => done({error: String(error)}));
            "#,
            "args": [rules, url]
        }),
    )?;
    ensure!(
        result["saved"] == "Saved. New connections follow these rules.",
        "Saving the firewall rules: {result}"
    );
    Ok(result["tried"].as_str().unwrap_or_default().to_owned())
}

fn check_firewall(driver: &Driver, session: &str, fixture: &Fixture) -> Result<()> {
    let port = fixture.address.port();
    let named = format!("http://{BLOCKER_TEST_HOST}:{port}/firewall");
    let numbered = fixture.url("/firewall");
    let open = |url: &str| driver.post(session, "/url", json!({ "url": url }));
    // ChromeDriver does not report this error, so look at the page.
    let ensure_blocked = |url: &str, why: &str| {
        let opened = open(url);
        let page = driver.post(
            session,
            "/execute/sync",
            json!({"script": "return document.documentElement.outerHTML;", "args": []}),
        )?;
        ensure!(
            page.as_str()
                .is_some_and(|page| page.contains("ERR_BLOCKED_BY_CLIENT")),
            "The firewall did not block {why}: {opened:?}, title {:?}",
            current_title(driver, session)
        );
        Ok(())
    };
    // Whether a page can reach a server, and how many addresses it finds for calls.
    let probe = |url: &str| {
        driver.post(
            session,
            "/execute/async",
            json!({
                "script": r#"
                    const [url, done] = arguments;
                    async function run() {
                        const fetched = await fetch(url, {mode: 'no-cors', cache: 'no-store'}).then(() => true, () => false);
                        const call = new RTCPeerConnection();
                        let candidates = 0;
                        call.onicecandidate = event => { if (event.candidate?.candidate) candidates++; };
                        call.createDataChannel('synthetic');
                        await call.setLocalDescription();
                        const deadline = Date.now() + 5000;
                        while (!candidates && Date.now() < deadline) {
                            await new Promise(resolve => setTimeout(resolve, 100));
                        }
                        call.close();
                        return {fetched, calls: candidates > 0};
                    }
                    run().then(done, error => done({error: String(error)}));
                "#,
                "args": [url]
            }),
        )
    };

    open(&named)?;
    let result = probe(&numbered)?;
    ensure!(
        result == json!({"fetched": true, "calls": true}),
        "Without rules, the firewall check cannot tell what is blocked: {result}"
    );

    let tried = set_firewall(
        driver,
        session,
        &format!("block {BLOCKER_TEST_HOST}"),
        &named,
    )?;
    ensure!(tried == "Blocked by line 1.", "Trying a rule: {tried}");
    ensure_blocked(&named, "a name")?;
    open(&numbered).context("The firewall blocked more than its rule")?;

    let tried = set_firewall(driver, session, "block 127.0.0.0/8", &named)?;
    ensure!(
        tried.starts_with("Allowed.") && tried.contains("IP addresses"),
        "Trying a rule for addresses: {tried}"
    );
    ensure_blocked(&named, "the address behind a name")?;
    ensure_blocked(&numbered, "an address")?;

    let rules = format!("allow {BLOCKER_TEST_HOST}\nblock 127.0.0.0/8 from {BLOCKER_TEST_HOST}");
    set_firewall(driver, session, &rules, &named)?;
    open(&numbered).context("A rule for one site applied to another")?;
    open(&named).context("The first matching rule did not decide")?;
    let result = probe(&numbered)?;
    ensure!(
        result == json!({"fetched": false, "calls": false}),
        "A page passed a rule for its site: {result}"
    );

    set_firewall(driver, session, "", &named)?;
    open(&named).context("Pages do not load again without firewall rules")?;
    Ok(())
}

fn check_managed_incognito(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    downloads: &Path,
    fixture: &Fixture,
    tls_port: u16,
) -> Result<()> {
    let session = driver.start_session(app, profile, downloads, BrowserMode::ManagedIncognito)?;
    let policies = check_builtin_policies(driver, &session)?;
    check_private_mode(driver, &session, &policies, fixture, tls_port)?;
    driver.post(&session, "/url", json!({"url": fixture.url("/normal")}))?;
    let cookies = driver.post(
        &session,
        "/execute/sync",
        json!({"script": "return document.cookie;", "args": []}),
    )?;
    ensure!(
        cookies == "",
        "Managed Incognito inherited Standard cookies"
    );
    session.close()?;
    check_network_log(profile)?;
    Ok(())
}

// The RAM-disk lifecycle is covered by the launcher tests; this checks the browser side.
fn check_managed_guest(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    fixture: &Fixture,
    tls_port: u16,
) -> Result<()> {
    let downloads = profile.with_extension("downloads");
    fs::create_dir_all(&downloads)?;
    let session = driver.start_session(app, profile, &downloads, BrowserMode::ManagedGuest)?;
    let policies = check_builtin_policies(driver, &session)?;
    check_private_mode(driver, &session, &policies, fixture, tls_port)?;
    for (name, value) in [
        ("DownloadRestrictions", json!(3)),
        ("PrinterTypeDenyList", json!(["pdf"])),
        ("DefaultFileSystemWriteGuardSetting", json!(2)),
    ] {
        validate_builtin_policy(name, &policies[name], &value)?;
    }
    driver.post(&session, "/url", json!({"url": fixture.url("/normal")}))?;
    driver.post(
        &session,
        "/execute/sync",
        json!({"script": "document.querySelector('#download').click(); return true;", "args": []}),
    )?;
    std::thread::sleep(Duration::from_secs(5));
    ensure!(
        fs::read_dir(&downloads)?.next().is_none(),
        "Guest saved a download despite DownloadRestrictions"
    );
    session.close()?;
    check_network_log(profile)?;
    Ok(())
}

fn session_inventory(profile: &Path) -> Result<BTreeMap<std::ffi::OsString, String>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(profile.join("Default/Sessions_Encrypted"))? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "Unexpected synthetic session file"
        );
        files.insert(entry.file_name(), stainless_release::sha256(&entry.path())?);
    }
    ensure!(
        !files.is_empty(),
        "The normal browser saved no session fixture"
    );
    Ok(files)
}

fn extension_configuration(profile: &Path, id: &str) -> Result<Value> {
    let mut configuration = serde_json::Map::new();
    for name in ["Preferences", "Secure Preferences"] {
        let path = profile.join("Default").join(name);
        if !path.exists() {
            continue;
        }
        let prefs: Value = serde_json::from_slice(&fs::read(path)?)?;
        if let Some(extension) = prefs["extensions"]["settings"].get(id) {
            configuration.insert(name.into(), extension.clone());
        }
    }
    ensure!(
        !configuration.is_empty(),
        "The normal browser retained no extension configuration"
    );
    Ok(Value::Object(configuration))
}

// Pinned tabs are a tracked pref, so pin through the browser rather than editing Preferences.
fn pin_tab(driver: &Driver, session: &str, extension: &str, url: &str) -> Result<()> {
    let original = driver.request(
        reqwest::Method::GET,
        &format!("/session/{session}/window"),
        json!({}),
    )?;
    let created = driver.post(session, "/window/new", json!({"type":"tab"}))?;
    driver.post(session, "/window", json!({"handle": created["handle"]}))?;
    driver.post(
        session,
        "/url",
        json!({"url": format!("chrome-extension://{extension}/pin.html")}),
    )?;
    let pinned = driver.post(session, "/execute/async", json!({
        "script": "const done = arguments[arguments.length - 1]; chrome.tabs.query({url: arguments[0]}).then(tabs => tabs.length === 1 ? chrome.tabs.update(tabs[0].id, {pinned: true}).then(tab => done(tab.pinned)) : done({tabs: tabs.length})).catch(error => done({error: String(error)}));",
        "args": [url]
    }))?;
    ensure!(
        pinned == true,
        "Could not pin the synthetic saved tab: {pinned}"
    );
    driver.request(
        reqwest::Method::DELETE,
        &format!("/session/{session}/window"),
        json!({}),
    )?;
    driver.post(session, "/window", json!({"handle": original}))?;
    Ok(())
}

fn startup_configuration(profile: &Path) -> Result<Value> {
    let prefs: Value = serde_json::from_slice(&fs::read(profile.join("Default/Preferences"))?)?;
    let local: Value = serde_json::from_slice(&fs::read(profile.join("Local State"))?)?;
    // Tracked prefs (startup type, pinned tabs) can live in Secure Preferences instead.
    let secure_path = profile.join("Default/Secure Preferences");
    let secure: Value = if secure_path.exists() {
        serde_json::from_slice(&fs::read(secure_path)?)?
    } else {
        Value::Null
    };
    let tracked = |key: &str| match &prefs[key] {
        Value::Null => secure[key].clone(),
        value => value.clone(),
    };
    Ok(json!({
        "session": tracked("session"),
        "pinned_tabs": tracked("pinned_tabs"),
        "profile_name": prefs["profile"]["name"],
        "exit_type": prefs["profile"]["exit_type"],
        "background_mode": local["background_mode"],
    }))
}

fn require_restored_tab(driver: &Driver, session: &str, profile: &Path, url: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let handles = driver.request(
            reqwest::Method::GET,
            &format!("/session/{session}/window/handles"),
            json!({}),
        )?;
        for handle in handles
            .as_array()
            .context("Browser returned no window handles")?
        {
            driver.post(session, "/window", json!({"handle": handle}))?;
            let location = driver.post(
                session,
                "/execute/sync",
                json!({"script": "return location.href;", "args": []}),
            )?;
            if location == url {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let targets = driver.post(
        session,
        "/goog/cdp/execute",
        json!({"cmd":"Target.getTargets","params":{}}),
    )?;
    let command = driver.post(
        session,
        "/goog/cdp/execute",
        json!({"cmd":"Browser.getBrowserCommandLine","params":{}}),
    )?;
    anyhow::bail!(
        "Expected restored synthetic tab {url}; targets={targets}; command={command}; saved configuration={}",
        startup_configuration(profile)?
    )
}

fn wait_for_fixture_extension(driver: &Driver, session: &str) -> Result<()> {
    let active = driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            function check() {
                if (document.documentElement.dataset.safeModeExtension === 'running') {
                    done(true);
                } else if (Date.now() >= deadline) {
                    done({error: 'Synthetic extension did not execute'});
                } else {
                    setTimeout(check, 50);
                }
            }
            check();
        "#,
            "args": []
        }),
    )?;
    ensure!(
        active == true,
        "Normal extension execution was not observed: {active}"
    );
    Ok(())
}

fn check_managed_safe_mode(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    downloads: &Path,
    fixture: &Fixture,
) -> Result<()> {
    fs::create_dir(profile)?;
    let rejected = profile.with_extension("rejected");
    fs::create_dir(&rejected)?;
    let retained = rejected.join("retained");
    fs::write(&retained, b"synthetic failed-start data")?;
    let diagnostics = File::create(rejected.join("startup.log"))?;
    let mut invalid = ProcessGuard(
        Command::new(app.join("Contents/MacOS/Stainless"))
            .env(
                "HOME",
                profile
                    .parent()
                    .context("Missing synthetic HOME")?
                    .join("home"),
            )
            .args([
                "--headless=new",
                "--use-mock-keychain",
                "--stainless-managed-mode=incognito",
                "--stainless-startup-safe-mode",
            ])
            .arg(format!("--user-data-dir={}", rejected.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(diagnostics))
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let rejected_status = loop {
        if let Some(status) = invalid.0.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < deadline,
            "The browser ignored an invalid Safe Mode startup request"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    ensure!(
        !rejected_status.success()
            && fs::read_to_string(rejected.join("startup.log"))?
                .contains("Safe Mode requires a managed Standard root")
            && fs::read(retained)? == b"synthetic failed-start data",
        "An unsupported actual-browser Safe Mode startup did not fail without deleting its data"
    );
    fs::write(
        profile.join("Local State"),
        serde_json::to_vec(&json!({"background_mode":{"enabled":true}}))?,
    )?;
    let extension = profile.with_extension("extension");
    fs::create_dir(&extension)?;
    fs::write(
        extension.join("manifest.json"),
        serde_json::to_vec(&json!({
            "manifest_version": 3,
            "name": "Synthetic Safe Mode extension",
            "version": "1.0",
            "host_permissions": ["http://127.0.0.1/*"],
            "content_scripts": [{
                "matches": ["http://127.0.0.1/*"],
                "js": ["content.js"],
                "run_at": "document_end"
            }],
            "background": {"service_worker":"background.js"}
        }))?,
    )?;
    fs::write(
        extension.join("content.js"),
        b"document.documentElement.dataset.safeModeExtension = 'running';\n",
    )?;
    fs::write(
        extension.join("pin.html"),
        b"<!doctype html><title>Synthetic pin</title>\n",
    )?;
    fs::write(
        extension.join("background.js"),
        format!(
            "function started() {{ fetch({}).catch(error => console.error(error)); }}\nchrome.runtime.onStartup.addListener(started);\nchrome.runtime.onInstalled.addListener(started);\nstarted();\n",
            serde_json::to_string(&fixture.url("/extension-background"))?
        ),
    )?;
    let session = driver.start_session_with_extension(
        app,
        profile,
        downloads,
        BrowserMode::ManagedStandard,
        Some(&extension),
    )?;
    driver.post(&session, "/url", json!({"url":"chrome://extensions/"}))?;
    let installed = driver.post(&session, "/execute/async", json!({
        "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            async function check() {
                const items = await chrome.developerPrivate.getExtensionsInfo({includeDisabled:true,includeTerminated:true});
                const extension = items.find(item => item.name === 'Synthetic Safe Mode extension');
                if (extension) done(extension.id);
                else if (Date.now() >= deadline) done({error:'Owned local extension did not load'});
                else setTimeout(check, 50);
            }
            check().catch(error => done({error:String(error)}));
        "#,
        "args": []
    }))?;
    let id = installed
        .as_str()
        .filter(|id| id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte)))
        .with_context(|| format!("The synthetic local extension was not loaded: {installed}"))?;
    driver.post(
        &session,
        "/url",
        json!({"url":fixture.url("/extension-check")}),
    )?;
    wait_for_fixture_extension(driver, &session)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while fixture.extension_startups.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    ensure!(
        fixture.extension_startups.load(Ordering::Acquire) > 0,
        "Normal extension background startup did not reach the loopback fixture"
    );
    driver.post(&session, "/url", json!({"url": "stainless://usage/"}))?;
    let listed = driver.post(
        &session,
        "/execute/async",
        json!({"script": r#"
            const done = arguments[0];
            const deadline = Date.now() + 15000;
            (function check() {
                const row = Array.from(document.querySelectorAll('#rows tr'))
                    .find(row => row.querySelector('.title').textContent === 'Extension: Synthetic Safe Mode extension');
                if (row || Date.now() > deadline) done(!!row);
                else setTimeout(check, 100);
            })();
        "#, "args": []}),
    )?;
    ensure!(
        listed == true,
        "The resources page does not list a running extension"
    );
    // Chromium 160 does not keep tracked prefs ChromeDriver writes into Preferences, so set the
    // startup type through Settings, which stores it with its integrity hash.
    driver.post(
        &session,
        "/url",
        json!({"url":"chrome://settings/onStartup"}),
    )?;
    let restore = driver.post(&session, "/execute/async", json!({
        "script": "const done = arguments[arguments.length - 1]; chrome.settingsPrivate.setPref('session.restore_on_startup', 1, '', ok => done(chrome.runtime.lastError ? String(chrome.runtime.lastError.message) : ok));",
        "args": []
    }))?;
    ensure!(
        restore == true,
        "Settings did not save session restoration: {restore}"
    );
    let saved_url = fixture.url("/saved-session");
    driver.post(&session, "/url", json!({"url":saved_url}))?;
    driver.post(&session, "/execute/sync", json!({
        "script": "sessionStorage.setItem('synthetic-saved-session','retained'); document.cookie='safe_fixture=identity; path=/'; return true;",
        "args": []
    }))?;
    pin_tab(driver, &session, id, &saved_url)?;
    session.close()?;
    check_network_log(profile)?;
    let control = driver.start_session_with_extension(
        app,
        profile,
        downloads,
        BrowserMode::ManagedStandard,
        Some(&extension),
    )?;
    require_restored_tab(driver, &control, profile, &saved_url)
        .context("Normal control could not restore its session before any Safe Mode launch")?;
    wait_for_fixture_extension(driver, &control)
        .context("Normal restart did not load its explicit local extension before Safe Mode")?;
    control.close()?;
    check_network_log(profile)?;
    let path = profile.join("Default/Preferences");
    let prefs: Value = serde_json::from_slice(&fs::read(&path)?)?;
    ensure!(
        prefs["profile"]["exit_type"] == "Normal",
        "The fixture browser must quit normally before testing automatic restoration"
    );
    let configuration = startup_configuration(profile)?;
    ensure!(
        configuration["session"]["restore_on_startup"] == 1
            && configuration["background_mode"]["enabled"] == true
            && configuration["pinned_tabs"] == json!([{"url":saved_url}]),
        "The saved fixture must request session restoration, background mode and its pinned tab, found {configuration}"
    );
    let extensions = extension_configuration(profile, id)?;
    let sessions = session_inventory(profile)?;
    let background_starts = fixture.extension_startups.load(Ordering::Acquire);

    let session = driver.start_session_with_extension(
        app,
        profile,
        downloads,
        BrowserMode::ManagedSafeMode,
        Some(&extension),
    )?;
    let targets = driver.post(
        &session,
        "/goog/cdp/execute",
        json!({"cmd":"Target.getTargets","params":{}}),
    )?;
    ensure!(
        targets["targetInfos"]
            .as_array()
            .is_some_and(|targets| targets.iter().all(|target| target["url"] != saved_url)),
        "Safe Mode automatically opened saved or pinned tabs: {targets}"
    );
    stainless_profiles::app::require_managed_safe_mode(app)?;
    let policies = check_builtin_policies(driver, &session)?;
    validate_builtin_policy(
        "BackgroundModeEnabled",
        &policies["BackgroundModeEnabled"],
        &json!(false),
    )?;
    validate_builtin_policy("RestoreOnStartup", &policies["RestoreOnStartup"], &json!(5))?;
    driver.post(
        &session,
        "/url",
        json!({"url":fixture.url("/safe-browsing")}),
    )?;
    let browsing = driver.post(&session, "/execute/sync", json!({
        "script": "return {title: document.title, extension: document.documentElement.dataset.safeModeExtension ?? null, cookie: document.cookie};",
        "args": []
    }))?;
    ensure!(
        browsing["title"] == "Stainless synthetic fixture"
            && browsing["extension"].is_null()
            && browsing["cookie"] == "safe_fixture=identity",
        "Safe Mode did not retain ordinary Standard browsing/identity without extension execution: {browsing}"
    );
    let safe_targets = driver.post(
        &session,
        "/goog/cdp/execute",
        json!({"cmd":"Target.getTargets","params":{}}),
    )?;
    ensure!(
        safe_targets["targetInfos"]
            .as_array()
            .is_some_and(|targets| targets.iter().all(|target| !target["url"]
                .as_str()
                .is_some_and(|url| url.starts_with(&format!("chrome-extension://{id}/"))))),
        "Safe Mode started a saved extension target: {safe_targets}"
    );
    ensure!(
        safe_targets["targetInfos"]
            .as_array()
            .is_some_and(|targets| targets.iter().all(|target| target["url"] != saved_url)),
        "Safe Mode restored a saved tab after initial startup: {safe_targets}"
    );
    session.close()?;
    check_network_log(profile)?;
    ensure!(
        session_inventory(profile)? == sessions,
        "Safe Mode rewrote or rotated the saved session/tab/app journals"
    );
    let after = (
        startup_configuration(profile)?,
        extension_configuration(profile, id)?,
    );
    ensure!(
        after == (configuration.clone(), extensions.clone()),
        "Safe Mode permanently changed saved startup, pinned-tab, identity or extension preferences: before {configuration} {extensions}, after {} {}",
        after.0,
        after.1
    );
    ensure!(
        fixture.extension_startups.load(Ordering::Acquire) == background_starts,
        "Safe Mode executed the saved extension's background worker"
    );

    let session = driver.start_session_with_extension(
        app,
        profile,
        downloads,
        BrowserMode::ManagedStandard,
        Some(&extension),
    )?;
    require_restored_tab(driver, &session, profile, &saved_url)
        .context("Normal relaunch did not restore the original session after Safe Mode exit")?;
    let retained = driver.post(&session, "/execute/sync", json!({
        "script": "return {session: sessionStorage.getItem('synthetic-saved-session'), cookie: document.cookie};",
        "args": []
    }))?;
    ensure!(
        retained["session"] == "retained" && retained["cookie"] == "safe_fixture=identity",
        "Normal relaunch lost the previous session's storage or identity: {retained}"
    );
    wait_for_fixture_extension(driver, &session)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while fixture.extension_startups.load(Ordering::Acquire) == background_starts
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    ensure!(
        fixture.extension_startups.load(Ordering::Acquire) > background_starts,
        "Normal relaunch did not re-enable the saved extension's background startup"
    );
    let policies = check_builtin_policies(driver, &session)?;
    ensure!(
        policies["BackgroundModeEnabled"].is_null() && policies["RestoreOnStartup"].is_null(),
        "Temporary Safe Mode policies survived normal relaunch"
    );
    session.close()?;
    check_network_log(profile)?;
    Ok(())
}

fn save_about_screenshot(driver: &Driver, session: &str, report: &Path) -> Result<()> {
    let screenshot = driver.post(
        session,
        "/goog/cdp/execute",
        json!({"cmd": "Page.captureScreenshot", "params": {"format": "png"}}),
    )?;
    let data = screenshot["data"]
        .as_str()
        .context("Browser returned no screenshot")?;
    let destination = report.with_file_name("stainless-about.png");
    let mut decoder = ProcessGuard(
        Command::new("/usr/bin/base64")
            .arg("-D")
            .stdin(Stdio::piped())
            .stdout(Stdio::from(File::create(&destination)?))
            .spawn()?,
    );
    let mut input = decoder
        .0
        .stdin
        .take()
        .context("Screenshot decoder has no input")?;
    input.write_all(data.as_bytes())?;
    drop(input);
    ensure!(
        decoder.0.wait()?.success(),
        "Cannot decode the browser screenshot"
    );
    ensure!(
        fs::read(&destination)?.starts_with(b"\x89PNG\r\n\x1a\n"),
        "Browser screenshot is not a PNG"
    );
    Ok(())
}

// Stainless's release leads; Chromium's version follows as the engine version.
fn displayed_version(workspace: &Workspace) -> String {
    let manifest = &workspace.manifest;
    format!(
        "{} (build {}) powered by Chromium {} (arm64)",
        manifest.product.version,
        manifest.product.build,
        manifest.chromium.version.as_deref().unwrap_or_default()
    )
}

// Release builds must not apply Chromium's bot-only field-trial testing config,
// and they present the Stainless identity by default.
fn inspect_sandbox(
    workspace: &Workspace,
    session: &Session,
    profile: &Path,
    other_root: Option<&Path>,
) -> Result<Value> {
    let mut command = workspace.chromium_command("python-bin/python3")?;
    command
        .arg(
            workspace
                .root
                .join("tests/fixtures/inspect_browser_sandbox.py"),
        )
        .arg("--browser-pid")
        .arg(session.browser_pid.to_string())
        .arg("--profile")
        .arg(profile);
    if let Some(root) = other_root {
        command.arg("--other-root").arg(root);
    }
    Ok(serde_json::from_str(&output(&mut command)?)?)
}

/// Runs two roots at once and checks that no sandboxed process of either browser can read or
/// change the other root. The browser processes themselves are not sandboxed.
fn check_live_storage_denial(
    workspace: &Workspace,
    driver: &Driver,
    app: &Path,
    downloads: &Path,
    fixture: &Fixture,
) -> Result<Value> {
    // Chromium's GPU sandbox may open the user's temporary directory, where no real root lives.
    let target = workspace.root.join("target");
    fs::create_dir_all(&target)?;
    let base = tempfile::Builder::new()
        .prefix("live-storage-")
        .tempdir_in(target)?;
    // Same layout as the original preview root and a managed root.
    let original = base.path().join("Stainless");
    let managed = base
        .path()
        .join("Stainless Profiles/profiles/p-synthetic/data");
    fs::create_dir_all(&managed)?;
    let first = driver.start_session(app, &original, downloads, BrowserMode::Standard)?;
    let second = driver.start_session(app, &managed, downloads, BrowserMode::ManagedStandard)?;
    for session in [&first, &second] {
        driver.post(session, "/url", json!({"url": fixture.url("/normal")}))?;
        driver.post(
            session,
            "/execute/sync",
            json!({"script": "document.cookie='fixture=live; path=/; Max-Age=3600'; return true;", "args": []}),
        )?;
    }
    for root in [&original, &managed] {
        wait_for_live_stores(root)?;
    }
    let evidence = json!({
        "original_root_browser": inspect_sandbox(workspace, &first, &original, Some(&managed))?,
        "managed_root_browser": inspect_sandbox(workspace, &second, &managed, Some(&original))?,
    });
    second.close()?;
    first.close()?;
    for root in [&original, &managed] {
        check_network_log(root)?;
    }
    Ok(evidence)
}

/// Chromium writes these stores some time after the first page loads.
fn wait_for_live_stores(root: &Path) -> Result<()> {
    let profile = root.join("Default");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let cookies = ["Network/Cookies", "Cookies"]
            .iter()
            .any(|path| profile.join(path).is_file());
        if cookies
            && root.join("Local State").is_file()
            && profile.join("Preferences").is_file()
            && profile.join("Encrypted History").is_file()
        {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "The live root {} has no complete set of stores",
            root.display()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn check_release_identity(release: &Value, chromium_version: Option<&str>) -> Result<()> {
    ensure!(
        release["variationsSource"]
            .as_str()
            .is_some_and(|source| !source.contains("field-trial-config")),
        "Release build applies Chromium's field-trial testing config: {release}"
    );
    let major = chromium_version
        .and_then(|version| version.split('.').next())
        .context("The manifest has no Chromium version")?;
    let token = format!(" Stainless/{major}.0.0.0");
    let brands: Vec<&str> = release["brands"]
        .as_array()
        .map(|brands| brands.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    ensure!(
        release["userAgent"]
            .as_str()
            .is_some_and(|agent| agent.ends_with(&token))
            && brands.contains(&"Stainless")
            && !brands.contains(&"Google Chrome"),
        "Default user agent is not the Stainless identity: {release}"
    );
    Ok(())
}

/// The packaged program starts, enters its sandbox and reads a file. Without a password it does not
/// connect.
fn check_vpn_helper(app: &Path) -> Result<()> {
    let key = "c3ludGhldGljLWtleS1mb3ItdGhlLXNtb2tlLXRlc3Q=";
    let config = format!(
        "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.1:51820\n"
    );
    let mut helper = Command::new(app.join(crate::package::VPN_HELPER))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("The VPN helper did not start")?;
    let written = helper
        .stdin
        .take()
        .context("The VPN helper has no input")?
        .write_all(format!("{}\n", json!({"config": config, "password": null})).as_bytes());
    let output = helper.wait_with_output()?;
    let said = String::from_utf8_lossy(&output.stdout);
    ensure!(
        written.is_ok()
            && output.status.success()
            && serde_json::from_str::<Value>(&said)
                .is_ok_and(|event| event["server"] == "203.0.113.1:51820"),
        "The VPN helper does not work: {said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

pub(super) fn check(workspace: &Workspace, app: &Path, report: &Path) -> Result<()> {
    ensure!(
        app.join("Contents/MacOS/Stainless").is_file(),
        "Expected the full Stainless.app"
    );
    check_vpn_helper(app)?;
    let temporary = tempfile::tempdir()?;
    let profile = temporary.path().join("synthetic-profile");
    let downloads = temporary.path().join("downloads");
    fs::create_dir(&downloads)?;
    let mut fixture = Fixture::start()?;
    let (_tls, tls_port) = start_tls_server(workspace, temporary.path())?;
    let driver = Driver::start(workspace, &temporary.path().join("chromedriver.log"))?;
    seed_threat_list(&profile)?;
    let session = driver.start_session(app, &profile, &downloads, BrowserMode::Standard)?;
    driver.post(&session, "/url", json!({"url": "chrome://version/"}))?;
    let product = driver.post(
        &session,
        "/execute/sync",
        json!({
            "script": "return {name: document.querySelector('tr .label')?.textContent.trim(), version: document.getElementById('copy-content')?.textContent.replace(/\\s+/g, ' ').trim(), text: document.body.innerText.slice(0, 400)};",
            "args": []
        }),
    )?;
    let displayed = displayed_version(workspace);
    ensure!(
        product["name"] == "Stainless"
            && product["version"] == displayed.as_str()
            && product["text"]
                .as_str()
                .is_some_and(|text| text.contains("Synctune Open")),
        "Version page still has inherited branding or version: {product}; expected {displayed}"
    );
    let release = driver.post(
        &session,
        "/execute/sync",
        json!({
            "script": "return {variationsSource: document.getElementById('variations-source')?.textContent.trim() ?? '', userAgent: navigator.userAgent, brands: navigator.userAgentData.brands.map(b => b.brand)};",
            "args": []
        }),
    )?;
    check_release_identity(&release, workspace.manifest.chromium.version.as_deref())?;
    check_builtin_policies(&driver, &session)?;
    check_component_delivery(&driver, &session)?;
    check_settings_ui(&driver, &session)?;
    check_new_tab_page(&driver, &session, &fixture)?;
    check_settings_marks(&driver, &session)?;
    check_yt_tv(&driver, &session, &fixture)?;
    check_resources_page(&driver, &session)?;
    check_page_style(&driver, &session)?;
    check_sidebar_layout(&driver, &session)?;
    check_internal_addresses(&driver, &session)?;
    check_search(&driver, &session, &fixture, tls_port)?;
    check_permission_list(&driver, &session)?;
    check_vault(
        &driver,
        &session,
        &profile,
        &downloads,
        &format!("http://{}", fixture.address),
    )?;
    check_sync(&driver, &session, &profile)?;
    driver.post(&session, "/url", json!({"url": "chrome://settings/help"}))?;
    let about = driver.post(&session, "/execute/async", json!({
        "script": r#"
            const done = arguments[arguments.length - 1];
            const deadline = Date.now() + 15000;
            function roots(root) {
                return [root, ...Array.from(root.querySelectorAll('*')).filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
            }
            function check() {
                const all = roots(document);
                const page = all.map(r => r.querySelector('settings-about-page')).find(Boolean);
                const text = all.flatMap(r => Array.from(r.querySelectorAll('*'))
                    .filter(e => !['STYLE', 'SCRIPT'].includes(e.tagName) && e.children.length === 0)
                    .map(e => e.textContent.trim())).join('\n');
                if (page && page.getBoundingClientRect().height > 0 && text.includes('About Stainless')) {
                    const profile = all.map(r => r.querySelector('#people .menu-label')).find(Boolean);
                    done({
                        title: document.title,
                        inheritedTitle: text.includes('About Chromium'),
                        copyrightOwner: text.includes('Synctune Open'),
                        version: text.split('\n').map(line => line.replace(/\s+/g, ' ')).find(line => line.startsWith('Version ')) ?? null,
                        profileTitle: profile?.textContent.trim(),
                        aiPageVisible: all.some(r => r.querySelector('a#ai')?.getBoundingClientRect().height > 0)
                    });
                } else if (Date.now() > deadline) {
                    done({error: 'About Stainless did not load', title: document.title, excerpt: text.slice(0, 2000)});
                } else {
                    setTimeout(check, 100);
                }
            }
            check();
        "#,
        "args": []
    }))?;
    ensure!(
        about["title"] == "Settings - About Stainless"
            && about["inheritedTitle"] == false
            && about["copyrightOwner"] == true
            && about["version"] == format!("Version {displayed}").as_str()
            && about["profileTitle"] == "Profiles"
            && about["aiPageVisible"] == false,
        "About page still has inherited branding or version: {about}; expected Version {displayed}"
    );
    save_about_screenshot(&driver, &session, report)?;
    // A renderer crash here fails the WebDriver command.
    driver.post(&session, "/url", json!({"url": "chrome://newtab/"}))?;
    let new_tab = driver.post(
        &session,
        "/execute/sync",
        json!({"script": "return document.readyState;", "args": []}),
    )?;
    ensure!(
        new_tab == "complete" || new_tab == "interactive",
        "New Tab page did not render: {new_tab}"
    );
    std::thread::sleep(Duration::from_secs(30));
    driver.post(&session, "/url", json!({"url": fixture.url("/normal")}))?;
    let found = driver.post(&session, "/execute/sync", json!({
        "script": "return document.title === 'Stainless synthetic fixture' && window.find('synthetic browsing fixture');",
        "args": []
    }))?;
    ensure!(
        found == true,
        "Navigation/find did not reach the synthetic fixture"
    );
    let cross_origin = format!("http://localhost:{}/cross-origin", fixture.address.port());
    let frame = driver.post(&session, "/execute/async", json!({
        "script": "const done = arguments[arguments.length - 1]; const frame = document.createElement('iframe'); frame.onload = () => done(true); frame.src = arguments[0]; document.body.append(frame);",
        "args": [cross_origin]
    }))?;
    ensure!(frame == true, "Cross-origin fixture did not load");
    let targets = driver.post(
        &session,
        "/goog/cdp/execute",
        json!({"cmd":"Target.getTargets","params":{}}),
    )?;
    ensure!(
        targets["targetInfos"]
            .as_array()
            .is_some_and(|targets| targets
                .iter()
                .any(|target| target["type"] == "iframe" && target["url"] == cross_origin)),
        "Cross-origin fixture was not placed in an out-of-process iframe"
    );
    let sandbox = inspect_sandbox(workspace, &session, &profile, None)?;
    ensure!(
        sandbox["native_sandboxed_renderers"]
            .as_u64()
            .is_some_and(|count| count > 0),
        "No native renderer sandbox evidence was returned"
    );
    let version = driver.post(
        &session,
        "/goog/cdp/execute",
        json!({"cmd":"Browser.getVersion","params":{}}),
    )?;
    ensure!(
        version["product"].as_str().is_some_and(|version| version
            .ends_with(workspace.manifest.chromium.version.as_deref().unwrap_or(""))),
        "Browser/Chromium version does not match the manifest"
    );
    let page = driver.post(
        &session,
        "/execute/sync",
        json!({"script": "return location.href;", "args": []}),
    )?;
    check_held_download(&driver, &session, &fixture, &downloads)?;
    driver.post(&session, "/url", json!({"url": page}))?;
    driver.post(&session, "/goog/cdp/execute", json!({
        "cmd":"Browser.setDownloadBehavior", "params":{"behavior":"allow","downloadPath": downloads}
    }))?;
    driver.post(&session, "/execute/sync", json!({
        "script":"document.cookie='fixture=normal; path=/; Max-Age=3600'; document.querySelector('#download').click(); return true;",
        "args":[]
    }))?;
    let start = Instant::now();
    while !downloads.join("fixture.txt").exists() && start.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(100));
    }
    ensure!(
        fs::read(downloads.join("fixture.txt"))? == b"synthetic Stainless download\n",
        "Downloaded fixture contents differ"
    );
    let tab = driver.post(&session, "/window/new", json!({"type":"tab"}))?;
    driver.post(&session, "/window", json!({"handle":tab["handle"]}))?;
    driver.post(&session, "/url", json!({"url":fixture.url("/second")}))?;
    let pdf = driver.post(
        &session,
        "/goog/cdp/execute",
        json!({"cmd":"Page.printToPDF","params":{}}),
    )?;
    ensure!(
        pdf["data"]
            .as_str()
            .is_some_and(|data| data.starts_with("JVBER")),
        "Print/PDF did not return a PDF"
    );
    let threat_protection = check_threat_protection(&driver, &session, &fixture)?;
    let blocker = check_blocker(&driver, &session, &fixture)?;
    check_proxy_choice(&driver, &session, &fixture)?;
    check_firewall(&driver, &session, &fixture)?;
    check_second_window(&driver, &session, &fixture.url("/normal"))?;
    let engine = default_search_engine(&driver, &session)?;
    ensure!(
        engine == "DuckDuckGo",
        "A new profile's address-bar search engine is {engine}, not DuckDuckGo"
    );
    let bookmarked = fixture.url("/second");
    ensure!(
        synthetic_bookmarks(&driver, &session, SYNTHETIC_BOOKMARK, Some(&bookmarked))?
            == [bookmarked.as_str()],
        "The bookmark manager did not save the synthetic bookmark"
    );
    session.close()?;
    check_network_log(&profile)?;
    check_tor_lookups(&profile)?;
    check_vault_storage(&profile)?;
    let saved = saved_bookmarks(&profile)?
        .context("The normal profile has no saved bookmarks after the browser quit")?;
    let plain_tabs = profile.join("Default/Sessions");
    ensure!(
        !plain_tabs.exists() || fs::read_dir(plain_tabs)?.next().is_none(),
        "The normal profile has its tabs in plain text"
    );
    ensure!(
        bookmarks_bar_addresses(&saved, SYNTHETIC_BOOKMARK) == [bookmarked.as_str()],
        "The synthetic bookmark was not written to the normal profile"
    );
    check_blocker_storage(&profile)?;
    vpn::check(
        &driver,
        app,
        &temporary.path().join("vpn"),
        &downloads,
        &fixture,
    )?;

    let session =
        driver.start_session(app, &profile, &downloads, BrowserMode::InheritedIncognito)?;
    driver.post(&session, "/url", json!({"url":fixture.url("/private")}))?;
    let cookie = driver.post(
        &session,
        "/execute/sync",
        json!({"script":"return document.cookie;","args":[]}),
    )?;
    ensure!(cookie == "", "Incognito inherited normal-profile cookies");
    session.close()?;
    check_network_log(&profile)?;

    let visits = |page: &str| {
        saved_history::history_rows(
            &profile.join("Default"),
            &format!("SELECT count(*) FROM urls WHERE url LIKE '%/{page}';"),
        )
    };
    ensure!(
        visits("private")? == "0",
        "Incognito URL leaked into normal profile history"
    );
    ensure!(
        visits("normal")? == "1",
        "Normal history did not persist across browser restarts"
    );

    check_managed_incognito(
        &driver,
        app,
        &temporary.path().join("managed-incognito"),
        &downloads,
        &fixture,
        tls_port,
    )?;
    check_managed_guest(
        &driver,
        app,
        &temporary.path().join("managed-guest"),
        &fixture,
        tls_port,
    )?;
    relay::check(
        &driver,
        app,
        &temporary.path().join("relay"),
        &fixture,
        tls_port,
    )?;
    relay::check_settings(
        &driver,
        app,
        &temporary.path().join("relay-settings"),
        &fixture,
        tls_port,
    )?;
    relay::check_tor_of_the_app(
        workspace,
        &driver,
        app,
        &temporary.path().join("relay-app"),
        tls_port,
    )?;
    check_managed_safe_mode(
        &driver,
        app,
        &temporary.path().join("managed-safe-mode"),
        &downloads,
        &fixture,
    )?;
    always_incognito::check(
        &driver,
        app,
        &temporary.path().join("always-incognito"),
        &downloads,
        &fixture,
    )?;
    site_separation::check(
        &driver,
        app,
        &temporary.path().join("site-separation"),
        &downloads,
    )?;
    import_preview::check(workspace, app, &temporary.path().join("import-preview"))?;
    macros::check(&driver, app, &temporary.path().join("macros"), &downloads)?;
    secret_fields::check(
        &driver,
        app,
        &temporary.path().join("secret-fields"),
        &downloads,
        &fixture,
    )?;
    spaces::check(
        &driver,
        app,
        &temporary.path().join("spaces"),
        &downloads,
        &fixture,
    )?;
    page_keys::check(
        &driver,
        app,
        &temporary.path().join("page-keys"),
        &downloads,
        &fixture,
    )?;
    clean_search::check(
        &driver,
        app,
        &temporary.path().join("clean-search"),
        &downloads,
        &fixture,
    )?;
    let live_storage = check_live_storage_denial(workspace, &driver, app, &downloads, &fixture)?;
    let session = driver.start_session(app, &profile, &downloads, BrowserMode::Standard)?;
    driver.post(&session, "/url", json!({"url":fixture.url("/normal")}))?;
    let restored_cookie = driver.post(
        &session,
        "/execute/sync",
        json!({"script":"return document.cookie;","args":[]}),
    )?;
    ensure!(
        restored_cookie == "fixture=normal",
        "Normal-profile cookie did not survive restart or Incognito isolation"
    );
    ensure!(
        synthetic_bookmarks(&driver, &session, SYNTHETIC_BOOKMARK, None)? == [bookmarked.as_str()],
        "The synthetic bookmark did not survive the browser restarts"
    );
    check_certificate_warning(&driver, &session, tls_port, true)?;
    driver.post(&session, "/url", json!({"url": "https://example.com/"}))?;
    let trusted_https = driver.post(
        &session,
        "/execute/sync",
        json!({
            "script": "return window.isSecureContext && document.title === 'Example Domain';",
            "args": []
        }),
    )?;
    ensure!(
        trusted_https == true,
        "Normal HTTPS did not load the public IANA example fixture"
    );
    let console = driver.post(&session, "/se/log", json!({"type": "browser"}))?;
    ensure!(
        console
            .as_array()
            .context("ChromeDriver returned no console log")?
            .iter()
            .filter_map(|entry| entry["message"].as_str())
            .all(|message| !message.contains("certificate added on this Mac")),
        "A public certificate authority was reported as one added on this Mac: {console}"
    );
    session.close()?;
    check_network_log(&profile)?;
    fixture.shutdown()?;
    let mut record = json!({
            "schema_version":1,
            "chromium_revision":workspace.manifest.chromium.revision,
            "product_version":workspace.manifest.product.version,
            "synthetic_navigation_find_tabs":true,
            "download_contents":true,
            "devtools_protocol_and_pdf":true,
            "history_restart_and_incognito_cookie_history_isolation":true,
            "bookmark_saved_to_profile_and_kept_across_restarts":true,
            "second_window_loads_beside_existing_tabs":true,
            "new_profile_default_search_engine":"DuckDuckGo",
            "self_signed_tls_rejected":true,
            "trusted_https_example_domain":true,
            "stainless_version_about_and_builtin_policy_source":true,
            "field_trial_testing_config_absent":true,
            "stainless_user_agent_identity":true,
            "new_tab_page_renders":true,
            "displayed_version":displayed,
            "google_component_delivery_unavailable":true,
            "google_service_settings_removed":true,
            "settings_search_and_local_controls":true,
            "repeatable_import_ui_with_synthetic_backend":true,
            "extension_update_control_removed_and_backend_denied":true,
            "managed_incognito_policies_and_fresh_cookie_state":true,
            "managed_guest_policies_and_blocked_download":true,
            "managed_safe_mode_extensions_background_and_session_suppression":true,
            "managed_safe_mode_saved_preferences_and_session_journals_retained":true,
            "managed_safe_mode_normal_relaunch_and_session_storage":true,
            "managed_safe_mode_invalid_browser_startup_rejected_without_data_loss":true,
            "managed_safe_mode_fixture":"explicit local extension and Chromium restart inputs, not an installed-extension UI workflow",
            "google_service_url_requests":0,
            "first_run_idle_observation_seconds":30,
            "chromedriver_background_network_suppression_excluded":true,
            "native_renderer_sandbox":sandbox,
            "live_storage_denied_between_roots":live_storage,
            "cross_origin_out_of_process_iframe":true,
            "threat_list_warning_and_session_exception":true,
            "threat_protection_default_on_and_breach_checks_opt_in":threat_protection,
            "pwned_passwords_requests_by_default":0,
            "clean_host_install":false,
            "installed_n_to_n_plus_one":false,
            "manual_native_browser_gates":"not_recorded"
    });
    record["vault_created_locked_unlocked_and_encrypted_on_disk"] = json!(true);
    // Added here because one `json!` with every entry exceeds the macro recursion limit.
    record["ad_and_tracker_blocker"] = blocker;
    record["public_root_not_reported_as_added"] = json!(true);
    record["clean_search_hides_by_rule_and_skips_tracking_links"] = json!(true);
    record["always_incognito_opens_every_page_in_incognito_and_keeps_nothing"] = json!(true);
    record["import_shows_a_preview_first_and_reads_other_browsers"] = json!(true);
    record["third_parties_cannot_connect_visits_to_two_sites"] = json!(true);
    fs::write(report, serde_json::to_vec_pretty(&record)?)?;
    println!("Synthetic full-browser smoke record: {}", report.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_stops_processes_started_by_a_wrapper() {
        let mut wrapper = Command::new("/bin/sh")
            .args(["-c", "sleep 300 & echo $!; wait"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(wrapper.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let helper = line.trim().to_owned();
        drop(ProcessGuard(wrapper));
        let deadline = Instant::now() + Duration::from_secs(10);
        while Command::new("/bin/ps")
            .args(["-o", "stat=", "-p", &helper])
            .output()
            .unwrap()
            .stdout
            .first()
            .is_some_and(|state| *state != b'Z')
        {
            assert!(
                Instant::now() < deadline,
                "wrapped helper {helper} survived"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn release_identity_rejects_the_testing_config_and_foreign_identities() {
        let stainless =
            "Mozilla/5.0 (Macintosh) Chrome/160.0.0.0 Safari/537.36 Stainless/160.0.0.0";
        let release = |source: &str, agent: &str, brands: &[&str]| json!({"variationsSource": source, "userAgent": agent, "brands": brands});
        let version = Some("160.0.8195.45");
        check_release_identity(&release("", stainless, &["Chromium", "Stainless"]), version)
            .unwrap();
        for invalid in [
            release("field-trial-config", stainless, &["Chromium", "Stainless"]),
            release(
                "",
                "Mozilla/5.0 (Macintosh) Chrome/159.0.0.0 Safari/537.36",
                &["Stainless"],
            ),
            release("", stainless, &["Chromium"]),
            release("", stainless, &["Stainless", "Google Chrome"]),
            release("", "Mozilla/5.0 Stainless/158.0.0.0", &["Stainless"]),
        ] {
            assert!(
                check_release_identity(&invalid, version).is_err(),
                "{invalid}"
            );
        }
        assert!(check_release_identity(&release("", stainless, &["Stainless"]), None).is_err());
    }

    #[test]
    fn validates_numeric_stainless_policy_metadata() {
        let policy = json!({
            "value": false,
            "source": "stainless",
            "level": 1,
            "scope": 1
        });
        validate_builtin_policy("SyntheticRestriction", &policy, &json!(false)).unwrap();
    }

    #[test]
    fn rejects_ineffective_or_malformed_stainless_policy_metadata() {
        let policy = json!({
            "value": false,
            "source": "stainless",
            "level": 1,
            "scope": 1
        });
        for (field, value) in [
            ("value", json!(true)),
            ("value", Value::Null),
            ("source", json!("platform")),
            ("level", json!(0)),
            ("level", json!(2)),
            ("level", json!("mandatory")),
            ("scope", json!(0)),
            ("scope", json!(2)),
            ("scope", json!("machine")),
        ] {
            let mut invalid = policy.clone();
            invalid[field] = value;
            let error = validate_builtin_policy("SyntheticRestriction", &invalid, &json!(false))
                .unwrap_err();
            assert!(error.to_string().contains("SyntheticRestriction"));
        }
        for field in ["value", "source", "level", "scope"] {
            let mut invalid = policy.clone();
            invalid.as_object_mut().unwrap().remove(field);
            assert!(
                validate_builtin_policy("SyntheticRestriction", &invalid, &json!(false)).is_err()
            );
        }
        assert!(
            validate_builtin_policy("SyntheticRestriction", &Value::Null, &json!(false)).is_err()
        );
    }

    #[test]
    fn detects_google_service_requests_without_matching_lookalike_hosts() {
        let log = json!({"events": [
            {"params": {"url": "https://clients2.google.com/service"}},
            {"params": {"url": "https://translate.googleapis.com/service"}},
            {"params": {"url": "https://gstatic.com/asset"}},
            {"params": {"url": "https://google.com.example.invalid/"}},
            {"params": {"url": "https://notgstatic.com/"}},
            {"params": {"url": "http://127.0.0.1:8080/fixture"}}
        ]});
        assert_eq!(
            google_service_requests(&log).unwrap(),
            vec![
                "https://clients2.google.com/service",
                "https://translate.googleapis.com/service",
                "https://gstatic.com/asset"
            ]
        );
        assert!(google_service_requests(&json!({})).is_err());
    }

    #[test]
    fn reads_only_matching_addresses_from_the_bookmarks_bar() {
        let file = json!({"roots": {
            "bookmark_bar": {"children": [
                {"type": "url", "name": SYNTHETIC_BOOKMARK, "url": "http://127.0.0.1:1/second"},
                {"type": "url", "name": "Another title", "url": "http://127.0.0.1:1/other"},
                {"type": "folder", "name": SYNTHETIC_BOOKMARK, "children": []},
                {"type": "url", "name": SYNTHETIC_BOOKMARK}
            ]},
            "other": {"children": [
                {"type": "url", "name": SYNTHETIC_BOOKMARK, "url": "http://127.0.0.1:1/elsewhere"}
            ]}
        }});
        assert_eq!(
            bookmarks_bar_addresses(&file, SYNTHETIC_BOOKMARK),
            ["http://127.0.0.1:1/second"]
        );
        assert!(bookmarks_bar_addresses(&json!({}), SYNTHETIC_BOOKMARK).is_empty());
    }

    #[test]
    fn closes_the_browser_session_when_a_smoke_check_returns_early() {
        use std::io::Read;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || -> Result<String> {
            let deadline = Instant::now() + Duration::from_secs(3);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => return Err(error.into()),
                }
            };
            // macOS sockets inherit O_NONBLOCK from their listener; reads must wait for the request.
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request)?;
            let mut length = 0usize;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header)?;
                if header == "\r\n" {
                    break;
                }
                if let Some((name, value)) = header.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse()?;
                }
            }
            reader.read_exact(&mut vec![0; length])?;
            let body = "{\"value\":null}";
            write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )?;
            Ok(request)
        });
        let mut process = Command::new("/usr/bin/true").spawn().unwrap();
        process.wait().unwrap();
        let log = tempfile::NamedTempFile::new().unwrap();
        let driver = Driver {
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap(),
            endpoint: format!("http://{address}"),
            log: log.path().to_path_buf(),
            _process: ProcessGuard(process),
        };
        let result: Result<()> = (|| {
            let _session = Session {
                driver: &driver,
                id: "synthetic-session".into(),
                browser_pid: 1,
                closed: false,
            };
            anyhow::bail!("synthetic smoke failure")
        })();
        assert!(result.is_err());
        assert!(
            server
                .join()
                .unwrap()
                .unwrap()
                .starts_with("DELETE /session/synthetic-session ")
        );
    }

    #[test]
    fn serves_only_synthetic_fixture_content() {
        let mut fixture = Fixture::start().unwrap();
        let response = Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(fixture.url("/"))
            .send()
            .unwrap()
            .text()
            .unwrap();
        assert!(response.contains("Stainless synthetic fixture"));
        fixture.shutdown().unwrap();
    }

    #[test]
    fn idle_preconnect_does_not_block_fixture_navigation() {
        let mut fixture = Fixture::start().unwrap();
        let idle = TcpStream::connect(fixture.address).unwrap();
        let response = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
            .get(fixture.url("/normal"))
            .send()
            .unwrap();
        assert!(response.status().is_success());
        drop(idle);
        fixture.shutdown().unwrap();
    }
}
