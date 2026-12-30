//! The browser with a VPN server that the smoke runs itself.

use super::{BrowserMode, Driver, Fixture, descendants, looked_up_names, read_network_log};
use crate::output;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use stainless_vpn_test_server::Server;
use std::net::UdpSocket;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Only the DNS server inside the tunnel knows it.
const SITE: &str = "site.example";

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

    /// Does something on stainless://vpn and waits for a state.
    fn vpn(&self, action: &str, args: Value, state: &str) -> Result<Value> {
        self.driver
            .post(self.session, "/url", json!({"url": "chrome://vpn/"}))?;
        let page = self.run(
            &format!(
                r#"
                const [args, state, done] = arguments;
                const $ = id => document.getElementById(id);
                const until = (ready, seconds) => new Promise((resolve, reject) => {{
                    const deadline = Date.now() + seconds * 1000;
                    (function check() {{
                        if (ready()) resolve();
                        else if (Date.now() > deadline) reject(new Error(`Waited for ${{ready}}`));
                        else setTimeout(check, 50);
                    }})();
                }});
                const describe = () => ({{
                    state: document.body.dataset.state,
                    says: $('state').textContent,
                    result: $('result').textContent,
                    server: $('server').textContent,
                    commands: !$('commands').hidden,
                    styled: getComputedStyle(document.documentElement).getPropertyValue('--accent') !== '',
                }});
                (async () => {{
                    await until(() => document.body.dataset.state, 10);
                    {action}
                    await until(() => document.body.dataset.state === state, 25);
                }})().then(() => done(describe()), error => done({{...describe(), error: String(error)}}));
                "#
            ),
            json!([args, state]),
        )?;
        ensure!(
            page["error"].is_null() && page["state"] == state && page["styled"] == true,
            "The VPN page did not become {state}: {page}"
        );
        Ok(page)
    }

    fn import(&self, config: &str, state: &str) -> Result<Value> {
        self.vpn(
            r#"
            const files = new DataTransfer();
            files.items.add(new File([args], 'synthetic.conf'));
            $('file').files = files.files;
            $('import').requestSubmit();
            await until(() => /^The file (was|cannot)/.test($('result').textContent), 10);
            "#,
            json!(config),
            state,
        )
    }

    /// The text of the page at an address, which may fail to load.
    fn open(&self, url: &str) -> Result<String> {
        // The error itself is on the page.
        let _ = self.driver.post(self.session, "/url", json!({"url": url}));
        self.text()
    }

    fn text(&self) -> Result<String> {
        let page = self.driver.post(
            self.session,
            "/execute/sync",
            json!({"script": "return `${location.protocol} ${document.body?.innerText}`;", "args": []}),
        )?;
        Ok(page.as_str().context("The page has no text")?.to_owned())
    }
}

fn helpers(browser: u32) -> Result<Vec<u32>> {
    let mut found = Vec::new();
    for process in descendants(browser) {
        let name = Command::new("/bin/ps")
            .args(["-o", "comm=", "-p", &process.to_string()])
            .output()?;
        if String::from_utf8_lossy(&name.stdout)
            .trim()
            .ends_with("/stainless-vpn")
        {
            found.push(process);
        }
    }
    Ok(found)
}

pub(super) fn check(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    downloads: &Path,
    fixture: &Fixture,
) -> Result<()> {
    let server = Server::start();
    let site = format!("http://{SITE}/");
    let local = fixture.url("/normal");
    let session = driver.start_session(app, profile, downloads, BrowserMode::Standard)?;
    let page = Page {
        driver,
        session: &session,
    };

    let refused = page.import("[Interface]\nPrivateKey = synthetic\n", "no_file")?;
    ensure!(
        refused["result"].as_str().is_some_and(
            |text| text.starts_with("The file was not added.") && !text.contains("synthetic")
        ),
        "A broken VPN file was not refused: {refused}"
    );
    let config = server
        .config()
        .replace("[Peer]", "PostUp = synthetic-command\n[Peer]");
    let added = page.import(&config, "off")?;
    ensure!(
        added["server"] == server.address.to_string().as_str() && added["commands"] == true,
        "The VPN page describes another file: {added}"
    );
    ensure!(
        helpers(session.browser_pid)?.is_empty() && server.seen.lock().unwrap().is_empty(),
        "The VPN connected without being turned on"
    );

    page.vpn("$('turn-on').click();", json!(null), "on")?;
    let text = page.open(&site)?;
    ensure!(
        text == "http: hello" && server.names().contains(&format!("{SITE} 1")),
        "A page did not come through the VPN: {text}, {:?}",
        server.names()
    );
    ensure!(
        page.open(&local)?.contains("synthetic browsing fixture"),
        "The VPN hides this Mac"
    );
    use_other_ways(&page)?;
    ensure!(
        server.names().contains(&format!("websocket.{SITE} 1")),
        "A WebSocket did not use the VPN: {:?}",
        server.names()
    );
    check_webrtc(&page)?;

    // Nothing answers any more.
    server.silent.store(true, Ordering::Release);
    let before = server.requests.lock().unwrap().len();
    page.open(&local)?;
    page.run(
        "fetch(arguments[0], {mode: 'no-cors'}).catch(() => {}); setTimeout(arguments[1], 1000);",
        json!([site]),
    )?;
    page.vpn("", json!(null), "no_answer")?;
    let text = page.open(&site)?;
    ensure!(
        !text.contains("hello"),
        "A page loaded without the VPN: {text}"
    );
    ensure!(
        server.requests.lock().unwrap().len() == before,
        "A request went around the silence"
    );
    server.silent.store(false, Ordering::Release);
    page.vpn("", json!(null), "on")?;

    // The program is started again after it ended.
    let running = helpers(session.browser_pid)?;
    ensure!(running.len() == 1, "Expected one VPN program: {running:?}");
    output(Command::new("/bin/kill").args(["-KILL", &running[0].to_string()]))?;
    wait_for_site(&page, &site)?;
    let started = helpers(session.browser_pid)?;
    ensure!(
        started.len() == 1 && started != running,
        "The VPN program did not start again: {started:?}"
    );
    session.close()?;
    ensure!(
        Command::new("/bin/ps")
            .args(["-p", &started[0].to_string()])
            .output()
            .is_ok_and(|listing| !listing.status.success()),
        "The VPN program outlives the browser"
    );
    check_log(profile)?;
    let stored = std::fs::read_to_string(profile.join("Default/Preferences"))?;
    ensure!(
        !stored.contains("PrivateKey") && !stored.contains(&server.address.to_string()),
        "The VPN file is not encrypted on the disk"
    );

    // Incognito uses the VPN of its profile.
    let session = driver.start_session(app, profile, downloads, BrowserMode::InheritedIncognito)?;
    let page = Page {
        driver,
        session: &session,
    };
    wait_for_site(&page, &site)?;
    session.close()?;
    check_log(profile)?;

    // It is on from the first page after a restart.
    let session = driver.start_session(app, profile, downloads, BrowserMode::Standard)?;
    let page = Page {
        driver,
        session: &session,
    };
    let first = page.open(&site)?;
    ensure!(
        first == "http: hello" || first.contains("Your VPN is not ready"),
        "The first page after a restart went around the VPN: {first}"
    );
    wait_for_site(&page, &site)?;
    page.vpn("$('turn-off').click();", json!(null), "off")?;
    ensure!(
        !page.open(&site)?.contains("hello"),
        "The VPN is still used after it was turned off"
    );
    page.vpn("$('remove-now').click();", json!(null), "no_file")?;
    ensure!(
        helpers(session.browser_pid)?.is_empty(),
        "The VPN program runs without a file"
    );
    session.close()?;
    // Without the VPN the lookup is in the log, so the check above would have found one.
    ensure!(
        !lookups_of_site(profile)?.is_empty(),
        "The log does not show lookups"
    );
    Ok(())
}

/// Pages try again by themselves, except in an automated browser.
fn wait_for_site(page: &Page, site: &str) -> Result<()> {
    let start = Instant::now();
    loop {
        let text = page.open(site)?;
        if text == "http: hello" {
            return Ok(());
        }
        ensure!(
            start.elapsed() < Duration::from_secs(30),
            "The page did not come back with the VPN: {text}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Other ways to look up a name or to connect.
fn use_other_ways(page: &Page) -> Result<()> {
    page.run(
        r#"
        const [site, done] = arguments;
        for (const rel of ['dns-prefetch', 'preconnect']) {
            const link = document.createElement('link');
            link.rel = rel;
            link.href = `https://${rel}.${site}`;
            document.head.append(link);
        }
        const socket = new WebSocket(`ws://websocket.${site}/`);
        socket.onerror = () => setTimeout(done, 1000);
        "#,
        json!([SITE]),
    )?;
    Ok(())
}

/// No packet leaves for a server that a page names, and no address of this Mac is shown to it.
fn check_webrtc(page: &Page) -> Result<()> {
    let stun = UdpSocket::bind("127.0.0.1:0")?;
    stun.set_read_timeout(Some(Duration::from_millis(100)))?;
    let candidates = page.run(
        r#"
        const [server, done] = arguments;
        const call = new RTCPeerConnection({iceServers: [{urls: server}]});
        const candidates = [];
        call.onicecandidate = event => {
            if (event.candidate?.candidate) candidates.push(event.candidate.candidate);
            if (!event.candidate) done(candidates);
        };
        setTimeout(() => done(candidates), 5000);
        call.createDataChannel('synthetic');
        call.createOffer().then(offer => call.setLocalDescription(offer));
        "#,
        json!([format!("stun:{}", stun.local_addr()?)]),
    )?;
    ensure!(
        candidates == json!([]) && stun.recv_from(&mut [0; 2048]).is_err(),
        "A page reached the network with UDP: {candidates}"
    );
    Ok(())
}

/// Names of the site that this Mac looked up itself.
fn lookups_of_site(profile: &Path) -> Result<Vec<String>> {
    let mut names = looked_up_names(&read_network_log(profile)?)?;
    names.retain(|name| name.contains(SITE));
    Ok(names)
}

fn check_log(profile: &Path) -> Result<()> {
    let leaked = lookups_of_site(profile)?;
    ensure!(
        leaked.is_empty(),
        "The browser looked up a name outside the VPN: {leaked:?}"
    );
    Ok(())
}
