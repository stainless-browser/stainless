//! Follows a space on the new tab page: here, in another window, closed and reopened.

use super::{BrowserMode, Driver, Fixture};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::Path;
use std::time::{Duration, Instant};

const NAME: &str = "Synthetic space";

/// Shows the section, and answers with its rows once one ends with the given note.
const ROWS: &str = r#"
    const [note, press, done] = arguments;
    const until = async get => {
        const deadline = Date.now() + 15000;
        while (Date.now() < deadline) {
            const value = get();
            if (value) return value;
            await new Promise(resolve => setTimeout(resolve, 50));
        }
        throw new Error('No response: ' + get + ' ' + document.body.innerText);
    };
    const $ = selector => document.querySelector(selector);
    (async () => {
        await until(() => $('#kinds input'));
        const box = Array.from(document.querySelectorAll('#section-list label'))
            .find(label => label.textContent === 'Spaces')?.querySelector('input');
        if (box && !box.checked) box.click();
        const row = await until(() => Array.from(document.querySelectorAll('#sections li'))
            .find(row => row.querySelector('small').textContent === note));
        const found = {name: row.firstChild.textContent, button: !!row.querySelector('button')};
        if (press) setTimeout(() => row.querySelector('button').click(), 100);
        return found;
    })().then(done, error => done({error: String(error)}));
"#;

pub(super) fn check(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    downloads: &Path,
    fixture: &Fixture,
) -> Result<()> {
    let session = driver.start_session(app, profile, downloads, BrowserMode::Space(NAME))?;
    let show = |note: &str, press: bool| -> Result<Value> {
        driver.post(&session, "/url", json!({"url": "chrome://newtab/"}))?;
        driver.post(
            &session,
            "/execute/async",
            json!({"script": ROWS, "args": [note, press]}),
        )
    };
    let windows = || -> Result<Vec<Value>> {
        let handles = driver.request(
            reqwest::Method::GET,
            &format!("/session/{}/window/handles", &*session),
            json!({}),
        )?;
        Ok(handles.as_array().context("No list of windows")?.clone())
    };
    let first = windows()?.pop().context("No window")?;

    // The page is in the space, so there is nothing to press.
    let here = show("Here", false)?;
    ensure!(
        here == json!({"name": NAME, "button": false}),
        "The space of the page: {here}"
    );

    // A closed window that only had an empty tab is not kept.
    driver.post(&session, "/url", json!({"url": fixture.url("/normal")}))?;
    let second = driver.post(&session, "/window/new", json!({"type": "window"}))?["handle"].clone();
    driver.post(&session, "/window", json!({"handle": second}))?;
    let open = show("", false)?;
    ensure!(
        open == json!({"name": NAME, "button": true}),
        "The space of another window: {open}"
    );

    driver.post(&session, "/window", json!({"handle": first}))?;
    driver.request(
        reqwest::Method::DELETE,
        &format!("/session/{}/window", &*session),
        json!({}),
    )?;
    driver.post(&session, "/window", json!({"handle": second}))?;
    let closed = show("Closed", true)?;
    ensure!(
        closed == json!({"name": NAME, "button": true}),
        "The closed space: {closed}"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while windows()?.len() != 2 {
        ensure!(
            Instant::now() < deadline,
            "The closed space did not open again"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let again = show("", false)?;
    ensure!(
        again == json!({"name": NAME, "button": true}),
        "The reopened space: {again}"
    );
    session.close()
}
