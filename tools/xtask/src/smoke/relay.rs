//! A Relay profile with a stand-in for Tor. Nothing but the helper may leave the browser.

use super::{
    BrowserMode, Driver, Fixture, check_builtin_policies, descendants, looked_up_names,
    read_network_log, validate_builtin_policy,
};
use crate::{Workspace, output, run};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use stainless_tor_test_server::{Asked, Kind, Server};
use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const SITE: &str = "site.example";
const OTHER_SITE: &str = "other.example";
/// Takes connections and never answers, so that the watcher has time to see one.
const SLOW_SITE: &str = "slow.example";
const TEXT: &str = "synthetic Stainless HTTPS fixture";

/// Looks at every connection of the browser's processes until it is dropped.
struct Watcher {
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<Seen>>>,
}

#[derive(Default)]
struct Seen {
    looks: usize,
    helper_used_tor: bool,
    /// Where the helpers listened, one after the other.
    helper_ports: BTreeSet<u16>,
    wrong: BTreeSet<String>,
}

struct Socket {
    process: u32,
    udp: bool,
    name: String,
}

fn sockets(processes: &[u32]) -> Result<Vec<Socket>> {
    let list = processes
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    // Fails if there is nothing to list.
    let listing = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-a", "-i", "-F", "pPn", "-p", &list])
        .output()?;
    let (mut found, mut process, mut udp) = (Vec::new(), 0, false);
    for line in String::from_utf8_lossy(&listing.stdout).lines() {
        match line.split_at_checked(1) {
            Some(("p", id)) => process = id.parse()?,
            Some(("P", protocol)) => udp = protocol == "UDP",
            Some(("n", name)) => found.push(Socket {
                process,
                udp,
                name: name.to_owned(),
            }),
            _ => {}
        }
    }
    Ok(found)
}

fn helpers(browser: u32) -> Result<Vec<u32>> {
    let mut found = Vec::new();
    for process in descendants(browser) {
        let name = Command::new("/bin/ps")
            .args(["-o", "comm=", "-p", &process.to_string()])
            .output()?;
        if String::from_utf8_lossy(&name.stdout)
            .trim()
            .ends_with("/stainless-tor")
        {
            found.push(process);
        }
    }
    Ok(found)
}

/// The port at the end of an address on this Mac.
fn local_port(address: &str) -> Option<u16> {
    address.strip_prefix("127.0.0.1:")?.parse().ok()
}

fn listening(sockets: &[Socket], processes: Option<&[u32]>) -> BTreeSet<u16> {
    sockets
        .iter()
        .filter(|socket| processes.is_none_or(|processes| processes.contains(&socket.process)))
        .filter(|socket| !socket.udp && !socket.name.contains("->"))
        .filter_map(|socket| local_port(&socket.name))
        .collect()
}

fn is_to_tor(socket: &Socket, helpers: &[u32], tor: SocketAddr) -> bool {
    helpers.contains(&socket.process)
        && socket
            .name
            .split_once("->")
            .is_some_and(|(_, to)| to == tor.to_string())
}

/// What `sockets` show that must not be there. `ports` are those where the browser or the helper
/// ever listened, because a connection can outlive that.
fn wrong_connections(
    sockets: &[Socket],
    helpers: &[u32],
    tor: SocketAddr,
    ports: &mut BTreeSet<u16>,
) -> Vec<String> {
    ports.extend(listening(sockets, None));
    sockets
        .iter()
        .filter(|socket| {
            let Some((from, to)) = socket.name.split_once("->") else {
                return socket.udp || local_port(&socket.name).is_none();
            };
            let to_tor = is_to_tor(socket, helpers, tor);
            let known = |address| local_port(address).is_some_and(|port| ports.contains(&port));
            socket.udp || !(to_tor || known(from) || known(to))
        })
        .map(|socket| format!("{} {}", socket.process, socket.name))
        .collect()
}

impl Watcher {
    fn start(browser: u32, tor: SocketAddr) -> Self {
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        let thread = std::thread::spawn(move || {
            let mut seen = Seen::default();
            let mut ports = BTreeSet::new();
            while !stop.load(Ordering::Acquire) {
                let helpers = helpers(browser)?;
                let sockets = sockets(&descendants(browser))?;
                seen.looks += usize::from(!sockets.is_empty());
                seen.helper_used_tor |= sockets
                    .iter()
                    .any(|socket| is_to_tor(socket, &helpers, tor));
                seen.helper_ports
                    .extend(listening(&sockets, Some(&helpers)));
                seen.wrong
                    .extend(wrong_connections(&sockets, &helpers, tor, &mut ports));
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(seen)
        });
        Self {
            stopping,
            thread: Some(thread),
        }
    }

    /// The ports of the helpers.
    fn finish(mut self) -> Result<BTreeSet<u16>> {
        self.stopping.store(true, Ordering::Release);
        let Ok(result) = self.thread.take().context("The watcher has ended")?.join() else {
            bail!("The watcher of connections failed");
        };
        let seen = result?;
        ensure!(
            seen.looks > 5 && seen.helper_used_tor,
            "The watcher missed the connection to Tor in {} looks",
            seen.looks
        );
        ensure!(
            seen.wrong.is_empty(),
            "Connections went around Tor: {:?}",
            seen.wrong
        );
        Ok(seen.helper_ports)
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            // The run has failed already.
            let _ = thread.join();
        }
    }
}

struct Page<'a> {
    driver: &'a Driver,
    session: &'a str,
}

impl Page<'_> {
    fn run(&self, script: &str, args: Value) -> Result<Value> {
        self.driver.post(
            self.session,
            "/execute/async",
            json!({"script": script, "args": args}),
        )
    }

    /// The text of the page at an address, which may fail to load.
    fn open(&self, url: &str) -> Result<String> {
        // The error itself is on the page.
        let _ = self.driver.post(self.session, "/url", json!({"url": url}));
        let text = self.run("arguments[0](document.body?.innerText ?? '');", json!([]))?;
        Ok(text.as_str().context("The page has no text")?.to_owned())
    }

    /// Pages try again by themselves, except in an automated browser.
    fn wait_for(&self, url: &str) -> Result<()> {
        let start = Instant::now();
        loop {
            let text = self.open(url)?;
            if text.contains(TEXT) {
                return Ok(());
            }
            ensure!(
                start.elapsed() < Duration::from_secs(30),
                "The page did not come through Tor: {text}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// The circuits that carried connections to a host.
fn circuits<'a>(asked: &'a [Asked], host: &str) -> BTreeSet<&'a Option<(String, String)>> {
    let to = format!("{host}:443");
    asked
        .iter()
        .filter(|asked| asked.to == to)
        .map(|asked| &asked.login)
        .collect()
}

pub(super) fn check(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    fixture: &Fixture,
    tls_port: u16,
) -> Result<()> {
    let tls = SocketAddr::from(([127, 0, 0, 1], tls_port));
    let (site, other) = (format!("{SITE}:443"), format!("{OTHER_SITE}:443"));
    let slow = TcpListener::bind("127.0.0.1:0")?;
    let slow_site = format!("{SLOW_SITE}:443");
    let sites = [
        (site.as_str(), tls),
        (other.as_str(), tls),
        (slow_site.as_str(), slow.local_addr()?),
    ];
    let tor = Server::start(Kind::Tor, &sites)?;
    let downloads = profile.with_extension("downloads");
    std::fs::create_dir_all(&downloads)?;
    let session = driver.start_session(
        app,
        profile,
        &downloads,
        BrowserMode::Relay(Some(tor.address)),
    )?;
    let watcher = Watcher::start(session.browser_pid, tor.address);
    let page = Page {
        driver,
        session: &session,
    };
    let (site, other) = (format!("https://{SITE}/"), format!("https://{OTHER_SITE}/"));

    let policies = check_builtin_policies(driver, &session)?;
    for (name, value) in [
        ("IncognitoModeAvailability", json!(2)),
        ("ExtensionInstallBlocklist", json!(["*"])),
        ("PasswordManagerEnabled", json!(false)),
        ("AuthSchemes", json!("basic,digest")),
        ("ComponentUpdatesEnabled", json!(false)),
        ("PromptForDownloadLocation", json!(true)),
        ("ExternalProtocolDialogShowAlwaysOpenCheckbox", json!(false)),
        ("DefaultSearchProviderEnabled", json!(true)),
        (
            "DefaultSearchProviderSearchURL",
            json!(
                "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/?q={searchTerms}"
            ),
        ),
        ("HttpAllowlist", json!(["[*.]onion"])),
    ] {
        validate_builtin_policy(name, &policies[name], &value)?;
    }

    // Each website has a circuit of its own, also for what it loads from the other.
    page.wait_for(&site)?;
    page.run(
        "fetch(arguments[0], {mode: 'no-cors'}).then(() => arguments[1](true), () => arguments[1](false));",
        json!([format!("{other}from-site")]),
    )?;
    let asked = tor.asked();
    ensure!(
        circuits(&asked, SITE).len() == 1 && circuits(&asked, OTHER_SITE) == circuits(&asked, SITE),
        "One website uses several circuits: {asked:?}"
    );
    page.wait_for(&other)?;
    let asked = tor.asked();
    ensure!(
        circuits(&asked, OTHER_SITE).len() == 2 && !asked.iter().any(|asked| asked.login.is_none()),
        "Two websites share a circuit: {asked:?}"
    );

    // This Mac is not reachable, whatever its name.
    for host in ["127.0.0.1", "localhost", "a.localhost", "[::1]"] {
        let text = page.open(&format!("http://{host}:{}/normal", fixture.address.port()))?;
        ensure!(
            !text.contains("synthetic browsing fixture"),
            "A Relay profile reached {host}"
        );
    }

    page.wait_for(&site)?;
    let interfaces = page.run(
        r#"
        const [site, done] = arguments;
        for (const rel of ['dns-prefetch', 'preconnect']) {
            const link = document.createElement('link');
            link.rel = rel;
            link.href = `https://${rel}.${site}`;
            document.head.append(link);
        }
        const found = ['RTCPeerConnection', 'webkitRTCPeerConnection', 'WebTransport'].filter(name => name in window);
        const socket = new WebSocket(`wss://websocket.${site}/`);
        socket.onerror = () => setTimeout(done, 1000, found);
        "#,
        json!([SITE]),
    )?;
    ensure!(
        interfaces == json!([]),
        "Pages see what cannot use Tor: {interfaces}"
    );
    let asked = tor.asked();
    ensure!(
        circuits(&asked, &format!("websocket.{SITE}")) == circuits(&asked, SITE),
        "A WebSocket did not use the circuit of its website: {asked:?}"
    );

    page.run(
        "fetch(arguments[0]).catch(() => {}); setTimeout(arguments[1], 2000);",
        json!([format!("https://{SLOW_SITE}/")]),
    )?;

    check_values(&page)?;

    // No app has this kind of link, so nothing opens if this goes wrong.
    page.run(
        "location.href = 'stainless-synthetic:link'; setTimeout(arguments[0], 1000);",
        json!([]),
    )?;
    let console = driver.post(&session, "/se/log", json!({"type": "browser"}))?;
    ensure!(
        console
            .to_string()
            .contains("Failed to launch 'stainless-synthetic:'"),
        "A link to another app was not handled: {console}"
    );
    // Nobody answers the question, so nothing is saved.
    page.run(
        r#"
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob(['synthetic']));
        link.download = 'synthetic.txt';
        link.click();
        setTimeout(arguments[0], 2000);
        "#,
        json!([]),
    )?;
    ensure!(
        std::fs::read_dir(&downloads)?.next().is_none(),
        "A Relay profile saved a download without an answer"
    );

    // Tor stops and comes back.
    tor.stop()?;
    let text = page.open(&site)?;
    ensure!(
        text.contains("The Tor network did not load this page"),
        "The page does not say that Tor is the reason: {text}"
    );
    let back = Server::start_at(
        &tor.address.to_string(),
        Kind::Tor,
        &[(&format!("{SITE}:443"), tls)],
    )?;
    page.wait_for(&site)?;

    // The helper is started again after it ended.
    let running = helpers(session.browser_pid)?;
    ensure!(running.len() == 1, "Expected one helper: {running:?}");
    output(Command::new("/bin/kill").args(["-KILL", &running[0].to_string()]))?;
    let text = page.open(&format!("{site}without-helper"))?;
    ensure!(!text.contains(TEXT), "A page loaded without the helper");
    page.wait_for(&site)?;
    let started = helpers(session.browser_pid)?;
    ensure!(
        started.len() == 1 && started != running,
        "The helper did not start again: {started:?}"
    );
    let circuits_after = back.asked();
    ensure!(
        circuits(&circuits_after, SITE).len() == 2,
        "A new helper used an old circuit: {circuits_after:?}"
    );

    let helper_ports = watcher.finish()?;
    session.close()?;
    ensure!(
        Command::new("/bin/ps")
            .args(["-p", &started[0].to_string()])
            .output()
            .is_ok_and(|listing| !listing.status.success()),
        "The helper outlives the browser"
    );
    check_log(profile, &helper_ports)?;
    // What the browser itself wants from the internet also goes to Tor, by name.
    for asked in tor.asked().iter().chain(&circuits_after) {
        let host = asked.to.rsplit_once(':').context("No port")?.0;
        ensure!(
            host.parse::<std::net::IpAddr>().is_err(),
            "Something looked up a name before Tor: {asked:?}"
        );
    }
    Ok(())
}

/// Each level does what its page says, and the page changes it for the next start. The Tor comes from the
/// settings, as the one of a user would.
pub(super) fn check_settings(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    fixture: &Fixture,
    tls_port: u16,
) -> Result<()> {
    const ONION: &str = "synthetic.onion";
    let tor = Server::start(
        Kind::Tor,
        &[
            (&format!("{SITE}:443"), ([127, 0, 0, 1], tls_port).into()),
            (&format!("{ONION}:80"), fixture.address),
        ],
    )?;
    let downloads = profile.with_extension("downloads");
    std::fs::create_dir_all(&downloads)?;
    std::fs::create_dir_all(profile)?;
    let settings = profile.join("settings.json");
    let port = tor.address.port();
    std::fs::write(
        &settings,
        json!({"version": 1, "level": "standard", "tor_port": port}).to_string(),
    )?;
    for (level, next) in [
        ("standard", Some("safer")),
        ("safer", Some("safest")),
        ("safest", None),
    ] {
        let saved: Value = serde_json::from_slice(&std::fs::read(&settings)?)?;
        // Without the port, the browser would start the Tor of the app.
        ensure!(
            saved == json!({"version": 1, "level": level, "tor_port": port}),
            "The settings are not those of {level}: {saved}"
        );
        let session = driver.start_session(app, profile, &downloads, BrowserMode::Relay(None))?;
        let page = Page {
            driver,
            session: &session,
        };
        check_level(&page, level, ONION)?;
        if level == "safest" {
            check_script_exceptions(&page, ONION)?;
            ensure!(
                serde_json::from_slice::<Value>(&std::fs::read(&settings)?)? == saved,
                "An exception is on the disk"
            );
        }
        if let Some(next) = next {
            let page = settings_page(driver, &session, &json!({"level": next}))?;
            ensure!(
                page == json!([level, "own", port.to_string(), true, true, false, "Saved."]),
                "The page of the Relay profile did not save {next}: {page}"
            );
        }
        session.close()?;
    }

    // What the user chose is not known, so nothing connects and no script runs.
    std::fs::write(&settings, "synthetic damage")?;
    let asked = tor.asked().len();
    let session = driver.start_session(
        app,
        profile,
        &downloads,
        BrowserMode::Relay(Some(tor.address)),
    )?;
    let page = Page {
        driver,
        session: &session,
    };
    let policies = check_builtin_policies(driver, &session)?;
    validate_builtin_policy(
        "DefaultJavaScriptSetting",
        &policies["DefaultJavaScriptSetting"],
        &json!(2),
    )?;
    let text = page.open(&format!("https://{SITE}/"))?;
    ensure!(
        !text.contains(TEXT)
            && tor.asked().len() == asked
            && helpers(session.browser_pid)?.is_empty(),
        "A Relay profile without its settings connected: {text}"
    );
    let page = settings_page(driver, &session, &json!({}))?;
    ensure!(
        page == json!(["", "", "9050", true, true, true, ""]),
        "The page does not ask for the settings again: {page}"
    );
    session.close()
}

fn check_level(page: &Page, level: &str, onion: &str) -> Result<()> {
    let policies = check_builtin_policies(page.driver, page.session)?;
    for (name, value) in [
        (
            "DefaultJavaScriptSetting",
            (level != "standard").then_some(json!(2)),
        ),
        (
            "DefaultJavaScriptJitSetting",
            (level != "standard").then_some(json!(2)),
        ),
        (
            "JavaScriptAllowedForUrls",
            (level == "safer").then_some(json!(["https://*", "[*.]onion"])),
        ),
    ] {
        match value {
            Some(value) => validate_builtin_policy(name, &policies[name], &value)?,
            None => ensure!(
                policies[name].is_null(),
                "{level} has the policy {name}: {}",
                policies[name]
            ),
        }
    }

    page.wait_for(&format!("https://{SITE}/"))?;
    let run = |script: &str| {
        page.driver.post(
            page.session,
            "/execute/sync",
            json!({"script": script, "args": []}),
        )
    };
    for address in [format!("https://{SITE}/"), format!("http://{onion}/")] {
        page.open(&address)?;
        // A script of the page, unlike the ones from here. Each media element has a source that is
        // not one, so that only a load ends in an error.
        run(r#"
            const script = document.createElement('script');
            script.textContent = "document.documentElement.dataset.ran = 'yes'";
            document.head.append(script);
            for (const kind of ['audio', 'video']) {
                const media = document.createElement(kind);
                media.muted = media.autoplay = true;
                media.src = '/synthetic-media';
                document.body.append(media);
            }
        "#)?;
        std::thread::sleep(Duration::from_secs(1));
        let found = run(r#"
            return {
                ran: document.documentElement.dataset.ran === 'yes',
                assembly: typeof WebAssembly === 'object',
                media: [...document.querySelectorAll('audio, video')].map(media => media.error !== null),
            };
        "#)?;
        let standard = level == "standard";
        ensure!(
            found
                == json!({
                    "ran": level != "safest",
                    "assembly": standard,
                    "media": [standard, standard],
                }),
            "The level {level} is different at {address}: {found}"
        );
    }
    Ok(())
}

/// One site may run scripts in Safest until the browser ends.
fn check_script_exceptions(page: &Page, onion: &str) -> Result<()> {
    let change = |script: &str, text: &str| {
        page.driver
            .post(page.session, "/url", json!({"url": "stainless://relay/"}))?;
        page.driver.post(
            page.session,
            "/execute/async",
            json!({
                "script": format!(r#"
                    const [text, done] = arguments;
                    const find = id => document.getElementById(id);
                    const until = condition => new Promise((resolve, reject) => {{
                        const start = Date.now();
                        (function check() {{
                            if (condition()) return resolve();
                            if (Date.now() - start > 10000) return reject(document.body.innerText);
                            setTimeout(check, 50);
                        }})();
                    }});
                    (async () => {{
                        await until(() => !find('exceptions').hidden);
                        {script}
                        await until(() => find('changed').textContent);
                        done([find('changed').textContent,
                            [...document.querySelectorAll('#sites li')].map(
                                item => item.firstChild.textContent)]);
                    }})().catch(error => done(String(error)));
                "#),
                "args": [text]
            }),
        )
    };
    let allow = |text: &str| change("find('site').value = text; find('allow').click();", text);
    let runs = |address: &str| -> Result<Value> {
        page.open(address)?;
        page.driver.post(
            page.session,
            "/execute/sync",
            json!({"script": r#"
                const script = document.createElement('script');
                script.textContent = "document.documentElement.dataset.ran = 'yes'";
                document.head.append(script);
                return [document.documentElement.dataset.ran === 'yes', typeof WebAssembly === 'object'];
            "#, "args": []}),
        )
    };
    let site = format!("https://{SITE}/");
    let onion_page = format!("http://{onion}/");
    let blocked = json!([false, false]);
    let allowed = json!([true, false]);

    let answer = allow(&format!("http://{SITE}"))?;
    ensure!(
        answer[1] == json!([]),
        "A site without HTTPS may run scripts: {answer}"
    );
    for (name, sites, pages) in [
        (SITE, json!([SITE]), [&allowed, &blocked]),
        (onion, json!([SITE, onion]), [&allowed, &allowed]),
    ] {
        let answer = allow(name)?;
        ensure!(
            answer == json!(["Scripts are allowed.", sites]),
            "The page does not allow scripts on {name}: {answer}"
        );
        for (address, expected) in [&site, &onion_page].into_iter().zip(pages) {
            let found = runs(address)?;
            ensure!(
                found == *expected,
                "After the exception for {name}, {address} has {found}"
            );
        }
    }
    let answer = change("document.querySelector('#sites button').click();", "")?;
    ensure!(
        answer[1] == json!([onion]) && runs(&site)? == blocked && runs(&onion_page)? == allowed,
        "An exception cannot be taken back: {answer}"
    );
    Ok(())
}

/// What the page shows, and what it says after a change.
fn settings_page(driver: &Driver, session: &str, change: &Value) -> Result<Value> {
    driver.post(session, "/url", json!({"url": "stainless://relay/"}))?;
    driver.post(
        session,
        "/execute/async",
        json!({
            "script": r#"
                const [change, done] = arguments;
                const find = id => document.getElementById(id);
                const until = condition => new Promise((resolve, reject) => {
                    const start = Date.now();
                    (function check() {
                        if (condition()) return resolve();
                        if (Date.now() - start > 10000) return reject(document.body.innerText);
                        setTimeout(check, 50);
                    })();
                });
                (async () => {
                    const {level, tor} = find('settings').elements;
                    await until(() => find('port').value);
                    const before = [level.value, tor.value, find('port').value, find('save').disabled,
                        getComputedStyle(document.querySelector('main')).backdropFilter !== 'none',
                        !find('unusable').hidden];
                    for (const choice of [change.level, change.tor]) {
                        if (choice) document.querySelector(`[value=${choice}]`).click();
                    }
                    if (change.bridges) {
                        find('bridges').value = change.bridges;
                        find('bridges').dispatchEvent(new Event('input', {bubbles: true}));
                    }
                    if (change.country !== undefined) {
                        find('country').value = change.country;
                        find('ask').click();
                        await until(() => !find('ask').disabled);
                        before.push(find('answer').textContent,
                            [...find('suggestion').options].map(option => option.text));
                    }
                    if (Object.keys(change).length && !find('save').disabled) {
                        find('save').click();
                        await until(() => find('status').textContent);
                    }
                    done([...before, find('status').textContent]);
                })().catch(error => done(String(error)));
            "#,
            "args": [change]
        }),
    )
}

/// The browser starts the program in the app. Here that is a stand-in, so nothing contacts the Tor
/// network.
pub(super) fn check_tor_of_the_app(
    workspace: &Workspace,
    driver: &Driver,
    app: &Path,
    folder: &Path,
    tls_port: u16,
) -> Result<()> {
    std::fs::create_dir(folder)?;
    let copy = folder.join("Stainless.app");
    run(Command::new("/bin/cp").arg("-Rc").arg(app).arg(&copy))?;
    let programs = ["tor", "lyrebird"].map(|name| copy.join("Contents/Helpers/Tor").join(name));
    for program in &programs {
        ensure!(program.is_file(), "The app has no {}", program.display());
    }
    run(workspace
        .command("cargo")
        .current_dir(&workspace.root)
        .args([
            "build",
            "--locked",
            "--package=stainless-tor",
            "--example=synthetic_tor",
        ]))?;
    for program in &programs {
        // A program that ran before keeps its old signature at the same file.
        std::fs::remove_file(program)?;
        std::fs::copy(
            workspace.root.join("target/debug/examples/synthetic_tor"),
            program,
        )?;
    }

    let site = format!("{SITE}:443");
    let tls = SocketAddr::from(([127, 0, 0, 1], tls_port));
    let server = Server::start(Kind::Tor, &[(&site, tls)])?;
    let profile = folder.join("profile");
    let data = profile.join("Tor");
    std::fs::create_dir_all(&data)?;
    std::fs::write(data.join("server"), server.address.to_string())?;
    std::fs::write(data.join("version"), "recommended")?;
    let session = driver.start_session(&copy, &profile, folder, BrowserMode::Relay(None))?;
    Page {
        driver,
        session: &session,
    }
    .wait_for(&format!("https://{SITE}/"))?;
    let read = |name: &str| std::fs::read_to_string(data.join(name));
    let allowed = read("allowed")?;
    ensure!(allowed.is_empty(), "The sandbox lets Tor {allowed}");
    ensure!(read("bridges")?.is_empty(), "Tor got bridges");

    // The page takes bridges, and no other text for the configuration of Tor.
    let bridge = format!("obfs4 192.0.2.1:443 {} cert=synthetic", "0A".repeat(20));
    let save = |bridges: &str| {
        settings_page(
            driver,
            &session,
            &json!({"tor": "given", "bridges": bridges}),
        )
    };
    let page = save(&format!("{bridge}\nControlPort 9051"))?;
    ensure!(
        page[6]
            .as_str()
            .is_some_and(|text| text.contains("Nothing was saved")),
        "The page took what is no bridge: {page}"
    );
    let page = save(&bridge)?;
    ensure!(
        page[6] == "Saved.",
        "The page did not save a bridge: {page}"
    );
    let settings = profile.join("settings.json");
    let saved = std::fs::read_to_string(&settings)?;
    ensure!(
        saved.contains("given_bridges") && !saved.contains("192.0.2.1"),
        "The bridge is not encrypted: {saved}"
    );
    session.close()?;
    wait_for_end_of_tor(&data)?;

    for (settings_text, expected) in [
        (saved, bridge.as_str()),
        (
            json!({"version": 1, "level": "standard", "public_bridges": "obfs4"}).to_string(),
            "obfs4 ",
        ),
    ] {
        std::fs::write(&settings, settings_text)?;
        std::fs::remove_file(data.join("bridges"))?;
        let session = driver.start_session(&copy, &profile, folder, BrowserMode::Relay(None))?;
        Page {
            driver,
            session: &session,
        }
        .wait_for(&format!("https://{SITE}/"))?;
        let used = read("bridges")?;
        ensure!(
            used.starts_with(&format!("UseBridges 1\nBridge {expected}")),
            "Tor does not use the bridge that starts with {expected}"
        );
        session.close()?;
        wait_for_end_of_tor(&data)?;
    }

    // Without the key for it, Tor must not start: the network would see it.
    std::fs::write(
        &settings,
        json!({"version": 1, "level": "standard", "given_bridges": "c3ludGhldGlj"}).to_string(),
    )?;
    std::fs::remove_file(data.join("bridges"))?;
    let session = driver.start_session(&copy, &profile, folder, BrowserMode::Relay(None))?;
    let page = settings_page(driver, &session, &json!({"tor": "app"}))?;
    ensure!(
        page[1] == "given" && page[6] == "Saved.",
        "The page does not show that the bridges are missing: {page}"
    );
    ensure!(
        !data.join("bridges").exists() && helpers(session.browser_pid)?.is_empty(),
        "Tor started without its bridges"
    );
    session.close()?;
    check_asking_for_bridges(driver, &copy, &profile, folder)
}

/// The stand-ins answer instead of the Tor Project, so nothing leaves this Mac.
fn check_asking_for_bridges(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    folder: &Path,
) -> Result<()> {
    let settings = profile.join("settings.json");
    let data = profile.join("Tor");
    let ask = json!({"tor": "asked", "country": "de"});
    std::fs::remove_file(&settings)?;
    // What hides the request does not start here, because it does not know a server.
    let session = driver.start_session(app, profile, folder, BrowserMode::Relay(None))?;
    let page = settings_page(driver, &session, &ask)?;
    ensure!(
        page[6]
            .as_str()
            .is_some_and(|text| text.contains("no usable answer"))
            && page[7] == json!([])
            && page[8] == ""
            && !settings.exists(),
        "The page does not say that there are no bridges: {page}"
    );
    session.close()?;
    wait_for_end_of_tor(&data)?;

    let helper = app.join("Contents/Helpers/stainless-tor");
    let real = helper.with_extension("real");
    std::fs::rename(&helper, &real)?;
    let bridge = format!("obfs4 192.0.2.7:443 {} cert=suggested", "0B".repeat(20));
    let answer = json!({"event": "bridges", "needed": true, "suggestions": [
        {"kind": "snowflake", "public": true, "bridges": ["192.0.2.8:443"]},
        {"kind": "obfs4", "public": false, "bridges": [bridge]},
    ]});
    // The second one is not chosen, so it must not be saved.
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\nread -r line\ncase \"$line\" in\n*'\"country\":\"de\"'*) echo '{answer}' ;;\nesac\n"
        ),
    )?;
    std::fs::set_permissions(&helper, std::fs::metadata(&real)?.permissions())?;
    let session = driver.start_session(app, profile, folder, BrowserMode::Relay(None))?;
    let page = settings_page(driver, &session, &ask)?;
    ensure!(
        page[6]
            .as_str()
            .is_some_and(|text| text.contains("for your country"))
            && page[7] == json!(["Snowflake: 1 public", "obfs4: 1 private"])
            && page[8] == "Saved.",
        "The page did not save a suggestion: {page}"
    );
    let text = std::fs::read_to_string(&settings)?;
    ensure!(
        text.contains("given_bridges") && !text.contains("192.0.2."),
        "The suggestion is not encrypted: {text}"
    );
    session.close()?;

    std::fs::rename(&real, &helper)?;
    let session = driver.start_session(app, profile, folder, BrowserMode::Relay(None))?;
    Page {
        driver,
        session: &session,
    }
    .wait_for(&format!("https://{SITE}/"))?;
    ensure!(
        std::fs::read_to_string(data.join("bridges"))? == "UseBridges 1\nBridge 192.0.2.8:443\n",
        "Tor does not use the suggested bridge"
    );
    session.close()?;
    wait_for_end_of_tor(&data)
}

fn wait_for_end_of_tor(data: &Path) -> Result<()> {
    let ended = data.join("ended");
    let start = Instant::now();
    while !ended.exists() {
        ensure!(
            start.elapsed() < Duration::from_secs(10),
            "Tor outlives the browser"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(std::fs::remove_file(ended)?)
}

/// What a page can read about this Mac is the same for every user.
fn check_values(page: &Page) -> Result<()> {
    let values = page.run(
        r#"
        const done = arguments[0];
        (async () => {
            const state = async name => {
                try { return (await navigator.permissions.query({name})).state; }
                catch (error) { return error.name; }
            };
            const canvas = document.createElement('canvas');
            canvas.getContext('2d').fillRect(0, 0, 9, 9);
            const fails = read => { try { read(); return 'read'; } catch (error) { return error.name; } };
            const hints = await navigator.userAgentData.getHighEntropyValues(
                ['architecture', 'bitness', 'model', 'platformVersion']);
            const media = query => matchMedia(query).matches;
            return {
                agent: navigator.userAgent.replace(/(Headless)?Chrome\/\d+/, 'Chrome/N'),
                brands: navigator.userAgentData.brands.map(({brand}) => brand)
                    .filter(brand => !/not/i.test(brand)).sort(),
                system: [hints.platform, hints.platformVersion, hints.architecture, hints.bitness, hints.model],
                languages: navigator.languages,
                locale: Intl.DateTimeFormat().resolvedOptions().locale,
                zone: [Intl.DateTimeFormat().resolvedOptions().timeZone, new Date(2026, 6, 1).getTimezoneOffset()],
                hardware: [navigator.hardwareConcurrency, navigator.deviceMemory],
                present: ['getBattery', 'getGamepads', 'connection', 'keyboard', 'requestMIDIAccess', 'gpu', 'usb',
                    'hid', 'serial', 'bluetooth', 'xr', 'presentation'].filter(name => name in navigator)
                    .concat(['speechSynthesis', 'PressureObserver'].filter(name => name in window)),
                webgl: ['webgl', 'webgl2'].filter(kind => document.createElement('canvas').getContext(kind)),
                drawing: [() => canvas.toDataURL(), () => canvas.getContext('2d').getImageData(0, 0, 9, 9),
                    () => new OffscreenCanvas(9, 9).getContext('2d').getImageData(0, 0, 9, 9)].map(fails),
                devices: (await navigator.mediaDevices.enumerateDevices()).length,
                steps: [innerWidth % 200, innerHeight % 100],
                screens: new Set([[innerWidth, innerHeight], [outerWidth, outerHeight],
                    [screen.width, screen.height], [screen.availWidth, screen.availHeight]].map(String)).size,
                place: [screenX, screenY, screenLeft, screenTop, screen.availLeft, screen.availTop],
                depth: [screen.colorDepth, screen.pixelDepth, devicePixelRatio, screen.isExtended,
                    screen.orientation.type, screen.orientation.angle],
                display: [`(device-width: ${innerWidth}px)`, `(device-height: ${innerHeight}px)`, '(resolution: 2dppx)',
                    '(color: 8)', '(color-gamut: srgb)', '(dynamic-range: standard)', '(hover: hover)',
                    '(pointer: fine)'].filter(query => !media(query))
                    .concat(['(color-gamut: p3)', '(dynamic-range: high)', '(any-pointer: coarse)'].filter(media)),
                scroll_bar: (() => {
                    const box = document.body.appendChild(document.createElement('div'));
                    box.style.cssText = 'width:100px;height:100px;overflow:scroll';
                    const width = box.offsetWidth - box.clientWidth;
                    box.remove();
                    return width;
                })(),
                accent: (() => {
                    const box = document.body.appendChild(document.createElement('div'));
                    box.style.color = 'AccentColor';
                    const color = getComputedStyle(box).color;
                    box.remove();
                    return color;
                })(),
                fonts: (() => {
                    const box = document.body.appendChild(document.createElement('span'));
                    box.textContent = 'mmmmmmmmmmlli';
                    box.style.fontSize = '99px';
                    const width = family => { box.style.fontFamily = family; return box.offsetWidth; };
                    const plain = width('monospace');
                    const found = ['Georgia', 'Verdana', 'Impact', 'Galvji', 'Party LET', 'STIX Two Text']
                        .filter(family => width(`"${family}", monospace`) !== plain);
                    box.remove();
                    return found;
                })(),
                local_font: await new FontFace('synthetic', 'local("Georgia")').load().then(() => 'loaded', error => error.name),
                sound: await (async () => {
                    const offline = new OfflineAudioContext(1, 4800, 48000);
                    const tone = new OscillatorNode(offline);
                    const reader = new AnalyserNode(offline);
                    tone.connect(reader).connect(offline.destination);
                    tone.start();
                    const heard = (await offline.startRendering()).getChannelData(0);
                    const read = new Float32Array(reader.fftSize);
                    reader.getFloatTimeDomainData(read);
                    const live = new AudioContext();
                    const values = [live.sampleRate, live.baseLatency, live.outputLatency,
                        live.destination.maxChannelCount, heard.length, heard.some(Boolean), read.some(Boolean),
                        'audioWorklet' in live, 'mediaCapabilities' in navigator];
                    await live.close();
                    return values;
                })(),
                clocks: [() => performance.now(), () => Date.now(), () => new Event('synthetic').timeStamp].map(read => {
                    const seen = new Set();
                    for (const start = read(); read() - start < 200;) { seen.add(read()); }
                    const times = [...seen];
                    return times.slice(1).every((time, index) => Math.round(time - times[index]) % 16 === 0);
                }),
                light: media('(prefers-color-scheme: light)'),
                calm: ['(prefers-reduced-motion)', '(prefers-reduced-transparency)', '(prefers-contrast)',
                    '(inverted-colors)', '(forced-colors: active)'].filter(media),
                granted: Object.entries(Object.fromEntries(await Promise.all(
                    ['geolocation', 'notifications', 'camera', 'microphone', 'clipboard-read', 'local-fonts',
                        'accelerometer', 'gyroscope', 'magnetometer', 'idle-detection', 'window-management']
                    .map(async name => [name, await state(name)])))).filter(([, value]) => value !== 'denied'),
            };
        })().then(done, error => done({error: String(error)}));
        "#,
        json!([]),
    )?;
    let expected = json!({
        "agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/N.0.0.0 Safari/537.36",
        "brands": ["Chromium", "Google Chrome"],
        "system": ["macOS", "15.0.0", "arm", "64", ""],
        "languages": ["en-US", "en"],
        "locale": "en-US",
        "zone": ["UTC", 0],
        "hardware": [8, 8],
        "present": [],
        "webgl": [],
        "drawing": ["SecurityError", "SecurityError", "SecurityError"],
        "devices": 0,
        "steps": [0, 0],
        "screens": 1,
        "place": [0, 0, 0, 0, 0, 0],
        "depth": [24, 24, 2, false, "landscape-primary", 0],
        "display": [],
        "scroll_bar": 0,
        "accent": "rgb(0, 117, 255)",
        "fonts": ["Georgia", "Verdana", "Impact"],
        "local_font": "NetworkError",
        "sound": [48000, 0.01, 0.016, 2, 4800, false, false, false, false],
        "clocks": [true, true, true],
        "light": true,
        "calm": [],
        "granted": [],
    });
    let different: Vec<_> = expected
        .as_object()
        .context("No values")?
        .iter()
        .filter(|(name, value)| values[*name] != **value)
        .map(|(name, value)| format!("{name}: {} instead of {value}", values[name]))
        .collect();
    ensure!(
        different.is_empty(),
        "A page can tell users apart by {different:#?} {}",
        values["error"]
    );
    Ok(())
}

/// The browser did not even try to go another way.
fn check_log(profile: &Path, helper_ports: &BTreeSet<u16>) -> Result<()> {
    let log = read_network_log(profile)?;
    let names = looked_up_names(&log)?;
    ensure!(names.is_empty(), "Names were looked up: {names:?}");
    let types = &log["constants"]["logEventTypes"];
    let (attempt, udp) = (&types["TCP_CONNECT_ATTEMPT"], &types["UDP_CONNECT"]);
    ensure!(
        attempt.is_number() && udp.is_number(),
        "NetLog does not know connections"
    );
    let (mut tcp, mut wrong) = (0, BTreeSet::new());
    for event in log["events"]
        .as_array()
        .context("NetLog has no event array")?
    {
        let address = event["params"]["address"].as_str().unwrap_or_default();
        if event["type"] == *udp {
            wrong.insert(format!("UDP {address}"));
        } else if event["type"] == *attempt && !address.is_empty() {
            tcp += 1;
            if !local_port(address).is_some_and(|port| helper_ports.contains(&port)) {
                wrong.insert(address.to_owned());
            }
        }
    }
    ensure!(
        tcp > 0 && wrong.is_empty(),
        "{tcp} connections, and these went around Tor: {wrong:?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(process: u32, udp: bool, name: &str) -> Socket {
        Socket {
            process,
            udp,
            name: name.into(),
        }
    }

    #[test]
    fn knows_connections_that_go_around_tor() {
        let tor = SocketAddr::from(([127, 0, 0, 1], 9050));
        let (browser, helper) = (1, 2);
        let mut ports = BTreeSet::new();
        let right = [
            socket(helper, false, "127.0.0.1:4000"),
            socket(helper, false, "127.0.0.1:4000->127.0.0.1:50001"),
            socket(helper, false, "127.0.0.1:50002->127.0.0.1:9050"),
            socket(browser, false, "127.0.0.1:50001->127.0.0.1:4000"),
            socket(browser, false, "127.0.0.1:3000"),
            socket(browser, false, "127.0.0.1:3000->127.0.0.1:50003"),
        ];
        assert!(wrong_connections(&right, &[helper], tor, &mut ports).is_empty());
        for (process, udp, name) in [
            // Tor itself is only for the helper.
            (browser, false, "127.0.0.1:50001->127.0.0.1:9050"),
            (browser, false, "127.0.0.1:50001->127.0.0.1:8080"),
            (browser, false, "192.0.2.5:50001->192.0.2.1:443"),
            (browser, false, "[::1]:50001->[::1]:4000"),
            (browser, false, "*:4000"),
            (browser, true, "*:5353"),
            (helper, true, "127.0.0.1:50001->127.0.0.1:9050"),
            (helper, false, "192.0.2.5:50001->192.0.2.1:443"),
        ] {
            let wrong = [socket(process, udp, name)];
            assert_eq!(
                wrong_connections(&wrong, &[helper], tor, &mut ports).len(),
                1,
                "{name}"
            );
        }
    }
}
