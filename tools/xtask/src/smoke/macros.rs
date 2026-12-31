//! Saves macros in Settings. The command palette, a native window, runs them.

use super::always_incognito::FIND;
use super::{BrowserMode, Driver};
use anyhow::{Result, ensure};
use serde_json::json;
use std::path::Path;

/// Answers with the macros that were there, and what the page says after saving.
const SAVE: &str = r#"
    const [text, done] = arguments;
    const until = async get => {
        const deadline = Date.now() + 15000;
        while (Date.now() < deadline) {
            const value = get();
            if (value) return value;
            await new Promise(resolve => setTimeout(resolve, 50));
        }
        throw new Error('No response: ' + get);
    };
    (async () => {
        const page = (await until(() => find('stainless-macros-settings'))).shadowRoot;
        const field = await until(() => page.querySelector('#macros'));
        // The page fills in the saved macros once.
        await new Promise(resolve => setTimeout(resolve, 500));
        const before = field.value;
        field.value = text;
        await until(() => !page.querySelector('#save').disabled);
        page.querySelector('#save').click();
        const status = await until(() => page.querySelector('#status').textContent.trim());
        return {before, status};
    })().then(done, error => done({error: String(error)}));
"#;

pub(super) fn check(driver: &Driver, app: &Path, profile: &Path, downloads: &Path) -> Result<()> {
    let session = driver.start_session(app, profile, downloads, BrowserMode::Standard)?;
    let save = |text: &str| {
        driver.post(&session, "/url", json!({"url": "chrome://settings/system"}))?;
        driver.post(
            &session,
            "/execute/async",
            json!({"script": format!("{FIND}\n{SAVE}"), "args": [text]}),
        )
    };
    let result = save("Morning: http://127.0.0.1/news, zoom in\nEvening: vault")?;
    ensure!(
        result["status"] == "Not saved. Line 2 is not a valid macro." && result["before"] == "",
        "Saving a macro that is not allowed: {result}"
    );
    let macros = "Morning: http://127.0.0.1/news, zoom in";
    let result = save(macros)?;
    ensure!(
        result["status"] == "Saved. They are in the command palette." && result["before"] == "",
        "Saving a macro: {result}"
    );
    let result = save("")?;
    ensure!(
        result["before"] == macros,
        "The macro was not there again: {result}"
    );
    session.close()
}
