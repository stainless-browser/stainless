//! "Always use Incognito": each way to open a page that works without a window.

use super::saved_history::history_rows;
use super::{BrowserMode, Driver, Fixture, ProcessGuard, Session, check_network_log};
use crate::output;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(super) const FIND: &str = r#"
    const find = (selector, root = document) => {
        const found = root.querySelector(selector);
        if (found) return found;
        for (const element of root.querySelectorAll('*')) {
            const inside = element.shadowRoot && find(selector, element.shadowRoot);
            if (inside) return inside;
        }
        return null;
    };
    const toggle = () =>
        find('settings-always-incognito-toggle')?.shadowRoot.querySelector('#toggle');
"#;

struct Page {
    url: String,
    context: String,
}

pub(super) struct Browser<'a> {
    pub(super) driver: &'a Driver,
    pub(super) session: &'a str,
}

impl Browser<'_> {
    fn devtools(&self, command: &str, params: Value) -> Result<Value> {
        self.driver.post(
            self.session,
            "/goog/cdp/execute",
            json!({"cmd": command, "params": params}),
        )
    }

    fn pages(&self) -> Result<Vec<Page>> {
        let targets = self.devtools("Target.getTargets", json!({}))?;
        targets["targetInfos"]
            .as_array()
            .context("The browser returned no targets")?
            .iter()
            .filter(|target| target["type"] == "page")
            .map(|target| {
                let text = |name: &str| {
                    let value = target[name].as_str();
                    value.with_context(|| format!("A page without {name}: {target}"))
                };
                Ok(Page {
                    url: text("url")?.to_owned(),
                    context: text("browserContextId")?.to_owned(),
                })
            })
            .collect()
    }

    /// The browsing context of the page at an address, once it is open.
    fn context_of(&self, address: &str) -> Result<String> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let pages = self.pages()?;
            if let Some(page) = pages.iter().find(|page| page.url.ends_with(address)) {
                return Ok(page.context.clone());
            }
            let open: Vec<_> = pages.into_iter().map(|page| page.url).collect();
            ensure!(
                Instant::now() < deadline,
                "{address} did not open. Open are {open:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Clicks once the element is there.
    pub(super) fn click(&self, element: &str) -> Result<()> {
        let clicked = self.driver.post(
            self.session,
            "/execute/async",
            json!({
                "script": format!(r#"
                    const done = arguments[0];
                    {FIND}
                    const deadline = Date.now() + 15000;
                    (function check() {{
                        const element = {element};
                        if (element && !element.disabled) {{
                            element.click();
                            done(true);
                        }} else if (Date.now() > deadline) {{
                            done(false);
                        }} else {{
                            setTimeout(check, 50);
                        }}
                    }})();
                "#),
                "args": []
            }),
        )?;
        ensure!(clicked == true, "Settings did not show {element}");
        Ok(())
    }

    /// The browser may refuse, because the page opens somewhere else.
    fn open(&self, url: &str, new_window: bool) {
        let _ = self.devtools(
            "Target.createTarget",
            json!({"url": url, "newWindow": new_window}),
        );
    }

    fn navigate(&self, url: &str) {
        let _ = self.driver.post(self.session, "/url", json!({"url": url}));
    }

    fn run(&self, script: &str) {
        let _ = self.driver.post(
            self.session,
            "/execute/sync",
            json!({"script": script, "args": []}),
        );
    }
}

fn wait_for_exit(process: u32) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Command::new("/bin/ps")
        .args(["-o", "pid=", "-p", &process.to_string()])
        .output()?
        .status
        .success()
    {
        ensure!(Instant::now() < deadline, "The browser did not end");
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// ChromeDriver can't start the browser with an address, as macOS and a terminal do.
fn start<'a>(
    driver: &'a Driver,
    app: &Path,
    profile: &Path,
    address: &str,
) -> Result<(ProcessGuard, Session<'a>)> {
    let port_file = profile.join("DevToolsActivePort");
    if port_file.exists() {
        fs::remove_file(&port_file)?;
    }
    let process = ProcessGuard(
        Command::new(app.join("Contents/MacOS/Stainless"))
            .args([
                "--headless=new",
                "--use-mock-keychain",
                "--lang=en-US",
                "--no-first-run",
                "--remote-debugging-port=0",
                "--restore-last-session",
            ])
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!(
                "--log-net-log={}",
                profile.with_extension("netlog.json").display()
            ))
            .arg(address)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let port = loop {
        if let Ok(text) = fs::read_to_string(&port_file)
            && let Some((port, _)) = text.split_once('\n')
        {
            break port.to_owned();
        }
        ensure!(Instant::now() < deadline, "The browser did not start");
        std::thread::sleep(Duration::from_millis(100));
    };
    let response = driver.request(
        reqwest::Method::POST,
        "/session",
        json!({"capabilities": {"alwaysMatch": {
            "goog:chromeOptions": {"debuggerAddress": format!("127.0.0.1:{port}")}
        }}}),
    )?;
    let session = Session {
        driver,
        id: response["sessionId"]
            .as_str()
            .context("ChromeDriver returned no session ID")?
            .to_owned(),
        browser_pid: process.0.id(),
        closed: false,
    };
    Ok((process, session))
}

fn stop(process: &mut ProcessGuard, session: Session) -> Result<()> {
    // The answer may be lost, because the browser ends.
    let _ = session.driver.post(
        &session,
        "/goog/cdp/execute",
        json!({"cmd": "Browser.close", "params": {}}),
    );
    let _ = session.close();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = process.0.try_wait()? {
            ensure!(status.success(), "The browser ended with {status}");
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "The browser did not quit");
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub(super) fn rows(database: &Path, query: &str) -> Result<String> {
    Ok(
        output(Command::new("/usr/bin/sqlite3").arg(database).arg(query))?
            .trim()
            .to_owned(),
    )
}

/// Nothing of the pages after `/normal` may be in the profile.
fn check_storage(profile: &Path, fixture: &Fixture) -> Result<()> {
    let default = profile.join("Default");
    let history = history_rows(&default, "SELECT url FROM urls;")?;
    ensure!(
        history == fixture.url("/normal"),
        "History has pages from Incognito: {history}"
    );
    let cookies = [default.join("Cookies"), default.join("Network/Cookies")]
        .into_iter()
        .find(|file| file.exists())
        .context("The profile has no cookie file")?;
    let cookies = rows(&cookies, "SELECT name FROM cookies;")?;
    ensure!(
        cookies == "outside",
        "The profile has cookies from Incognito: {cookies}"
    );
    let needle = fixture.url("/incognito-");
    let mut folders = vec![profile.to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                folders.push(entry.path());
            // Only ChromeDriver turns this log on.
            } else if entry.file_type()?.is_file() && entry.file_name() != "chrome_debug.log" {
                let bytes = fs::read(entry.path())?;
                ensure!(
                    !bytes
                        .windows(needle.len())
                        .any(|part| part == needle.as_bytes()),
                    "{} names a page from Incognito",
                    entry.path().display()
                );
            }
        }
    }
    Ok(())
}

pub(super) fn check(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    downloads: &Path,
    fixture: &Fixture,
) -> Result<()> {
    let session = driver.start_session(app, profile, downloads, BrowserMode::Standard)?;
    let browser = Browser {
        driver,
        session: &session,
    };
    browser.navigate(&fixture.url("/normal"));
    browser.run("document.cookie = 'outside=1; max-age=3600';");
    // Quitting writes both to the profile, unlike the crash below.
    session.close()?;

    let session = driver.start_session(app, profile, downloads, BrowserMode::Standard)?;
    let browser = Browser {
        driver,
        session: &session,
    };
    browser.navigate(&fixture.url("/normal"));
    let window = driver.post(&session, "/window/new", json!({"type": "tab"}))?;
    driver.post(&session, "/window", json!({"handle": window["handle"]}))?;
    browser.navigate("chrome://settings/privacy");
    let outside = browser.context_of("settings/privacy")?;
    browser.click("toggle()")?;
    browser.click("find('#confirmDialog #turnOn')")?;
    browser.click("find('#deleteDialog #keep')")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut open = browser.pages()?;
        open.retain(|page| page.url.starts_with("http"));
        let Some(page) = open.first() else {
            break;
        };
        ensure!(
            Instant::now() < deadline,
            "{} stayed open outside Incognito",
            page.url
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let in_incognito = |browser: &Browser, address: &str, outside: &str| -> Result<()> {
        ensure!(
            browser.context_of(address)? != outside,
            "{address} opened outside Incognito"
        );
        Ok(())
    };
    let address = |name: &str| fixture.url(&format!("/incognito-{name}"));
    browser.run(&format!("window.open('{}');", address("opened")));
    in_incognito(&browser, "/incognito-opened", &outside)?;
    browser.run(&format!("location.href = '{}';", address("moved")));
    in_incognito(&browser, "/incognito-moved", &outside)?;
    browser.navigate(&address("typed"));
    in_incognito(&browser, "/incognito-typed", &outside)?;
    browser.open(&address("window"), true);
    in_incognito(&browser, "/incognito-window", &outside)?;
    browser.open("chrome://newtab/", false);
    in_incognito(&browser, "newtab/", &outside)?;
    ensure!(
        browser.context_of("settings/privacy")? == outside,
        "Settings did not stay open"
    );

    let process = session.browser_pid;
    let _ = browser.devtools("Browser.crash", json!({}));
    let _ = session.close();
    wait_for_exit(process)?;

    // The start asks to restore the last session, as after an update.
    let (mut process, session) = start(driver, app, profile, &address("start"))?;
    let browser = Browser {
        driver,
        session: &session,
    };
    let incognito = browser.context_of("/incognito-start")?;
    ensure!(
        browser.pages()?.len() == 1,
        "Tabs came back after the crash"
    );
    browser.run("document.cookie = 'inside=1; max-age=3600';");
    browser.open("chrome://settings/privacy", false);
    ensure!(
        browser.context_of("settings/privacy")? != incognito,
        "Settings opened in Incognito"
    );
    stop(&mut process, session)?;
    check_storage(profile, fixture)?;

    let file = profile.with_extension("html");
    fs::write(&file, "<title>Synthetic file</title>")?;
    let (mut process, session) = start(
        driver,
        app,
        profile,
        file.to_str().context("The path is not UTF-8")?,
    )?;
    let browser = Browser {
        driver,
        session: &session,
    };
    let incognito = browser.context_of(".html")?;
    browser.open("chrome://settings/privacy", false);
    ensure!(
        browser.context_of("settings/privacy")? != incognito,
        "A file opened outside Incognito"
    );
    stop(&mut process, session)?;

    // A profile whose settings are lost still opens Incognito.
    for name in ["Preferences", "Secure Preferences"] {
        let settings = profile.join("Default").join(name);
        if settings.exists() {
            fs::write(settings, "{}")?;
        }
    }
    let (mut process, session) = start(driver, app, profile, &address("lost"))?;
    let browser = Browser {
        driver,
        session: &session,
    };
    let incognito = browser.context_of("/incognito-lost")?;
    browser.open("chrome://settings/privacy", false);
    let outside = browser.context_of("settings/privacy")?;
    ensure!(
        outside != incognito,
        "Lost settings opened a page outside Incognito"
    );

    // Off again, without a restart.
    let handles = driver.request(
        reqwest::Method::GET,
        &format!("/session/{}/window/handles", &*session),
        json!({}),
    )?;
    for handle in handles.as_array().context("No window handles")? {
        driver.post(&session, "/window", json!({"handle": handle}))?;
        let url = driver.post(
            &session,
            "/execute/sync",
            json!({"script": "return location.href;", "args": []}),
        )?;
        if url.as_str().is_some_and(|url| url.contains("settings")) {
            break;
        }
    }
    browser.click("toggle()")?;
    browser.open(&fixture.url("/normal"), false);
    ensure!(
        browser.context_of("/normal")? == outside,
        "Pages still opened in Incognito after it was turned off"
    );
    stop(&mut process, session)?;
    check_network_log(profile)
}
