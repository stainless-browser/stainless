//! Moves around pages with single keys.

use super::{BrowserMode, Driver, Fixture, change_appearance};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::Path;
use std::time::{Duration, Instant};

const ESCAPE: char = '\u{1b}';

/// The policy allows no style or script from the page itself: the labels must work anyway.
const PAGE: &str = "<head><title>Keys</title>\
    <meta http-equiv=Content-Security-Policy content=\"default-src 'none'\"></head>\
    <body><a href='#there'>There</a> <button>Button</button> <input>\
    <a href='?new'>New</a> <a href='#away' hidden>Hidden</a>\
    <table height=5000><td>Long</table></body>";

struct Tab<'a> {
    driver: &'a Driver,
    session: &'a str,
}

impl Tab<'_> {
    /// Not WebDriver's own keys: those stop at the page.
    fn press(&self, keys: &str) -> Result<()> {
        for key in keys.chars() {
            let escape = key == ESCAPE;
            let code = if escape {
                27
            } else {
                u32::from(key.to_ascii_uppercase())
            };
            let name = if escape {
                "Escape".to_owned()
            } else {
                key.to_string()
            };
            for kind in ["rawKeyDown", "char", "keyUp"] {
                if escape && kind == "char" {
                    continue;
                }
                let mut params = json!({
                    "type": kind,
                    "key": name,
                    "windowsVirtualKeyCode": code,
                    // Any will do, but without one the browser does not get the key.
                    "nativeVirtualKeyCode": if escape { 53 } else { 1 },
                });
                if kind == "char" {
                    params["text"] = json!(name);
                }
                self.driver.post(
                    self.session,
                    "/goog/cdp/execute",
                    json!({"cmd": "Input.dispatchKeyEvent", "params": params}),
                )?;
            }
        }
        Ok(())
    }

    fn read(&self, script: &str) -> Result<Value> {
        self.driver.post(
            self.session,
            "/execute/sync",
            json!({"script": format!("return {script};"), "args": []}),
        )
    }

    fn wait(&self, script: &str) -> Result<()> {
        let start = Instant::now();
        while self.read(script)? != true {
            ensure!(
                start.elapsed() < Duration::from_secs(5),
                "The keys did not lead to {script}: at {}, scrolled {}",
                self.read("location.href")?,
                self.read("scrollY")?
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    fn windows(&self) -> Result<usize> {
        let windows = self.driver.request(
            reqwest::Method::GET,
            &format!("/session/{}/window/handles", self.session),
            json!({}),
        )?;
        Ok(windows.as_array().context("No list of windows")?.len())
    }
}

/// Whether the labels are in the page. Their text is out of its sight.
const LABELS: &str = "document.querySelector(':popover-open') !== null";
const NO_LABELS: &str = "document.querySelector(':popover-open') === null";

pub(super) fn check(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    downloads: &Path,
    fixture: &Fixture,
) -> Result<()> {
    let session = driver.start_session(app, profile, downloads, BrowserMode::Standard)?;
    let tab = Tab {
        driver,
        session: &session,
    };
    let open = || {
        driver.post(&session, "/url", json!({"url": fixture.url("/normal")}))?;
        driver.post(
            &session,
            "/execute/sync",
            json!({"script": "document.documentElement.innerHTML = arguments[0];", "args": [PAGE]}),
        )
    };

    // Otherwise the page counts as hidden while the screen is locked, and its keys end there.
    driver.post(
        &session,
        "/goog/cdp/execute",
        json!({"cmd": "Emulation.setFocusEmulationEnabled", "params": {"enabled": true}}),
    )?;

    // Off until the user turns it on.
    open()?;
    tab.press("Gf")?;
    std::thread::sleep(Duration::from_millis(500));
    ensure!(
        tab.read("scrollY === 0")? == true && tab.read(NO_LABELS)? == true,
        "The page keys work without the setting"
    );
    change_appearance(driver, &session, "stainless.page_keys", json!(true))?;
    open()?;

    tab.press("j")?;
    tab.wait("scrollY === 60")?;
    tab.press("G")?;
    tab.wait("scrollY > 4000")?;
    tab.press("gg")?;
    tab.wait("scrollY === 0")?;

    // The first label is the first link.
    tab.press("f")?;
    tab.wait(LABELS)?;
    tab.press(&ESCAPE.to_string())?;
    tab.wait(NO_LABELS)?;
    tab.press("f")?;
    tab.wait(LABELS)?;
    tab.press("s")?;
    tab.wait("location.hash === '#there'")?;
    tab.wait(NO_LABELS)?;

    // The third is the field, which then takes the keys until Escape.
    tab.press("f")?;
    tab.wait(LABELS)?;
    tab.press("d")?;
    tab.wait("document.activeElement.localName === 'input'")?;
    tab.press("jG")?;
    tab.wait("document.activeElement.value === 'jG'")?;
    tab.press(&ESCAPE.to_string())?;
    tab.wait("document.activeElement === document.body")?;

    // Keys go to the page until Escape.
    tab.press("iG")?;
    std::thread::sleep(Duration::from_millis(500));
    ensure!(
        tab.read("scrollY === 0")? == true,
        "The page did not get a key that was for it"
    );
    tab.press(&ESCAPE.to_string())?;

    let before = tab.windows()?;
    tab.press("F")?;
    tab.wait(LABELS)?;
    tab.press("f")?;
    let start = Instant::now();
    while tab.windows()? != before + 1 {
        ensure!(
            start.elapsed() < Duration::from_secs(5),
            "A link did not open in a new tab"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    ensure!(
        tab.read("document.title === 'Keys'")? == true,
        "The page of the link is gone"
    );
    session.close()
}
