//! Fills in a form, quits and restores the session, which brings back what the browser saved.

use super::{BrowserMode, Driver, Fixture};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{Duration, Instant},
};

pub(super) const PAGE: &str = r#"<!doctype html><title>Synthetic form</title>
<input id="plain"><input id="street" autocomplete="shipping street-address">
<input id="password" type="password">
<input id="login" autocomplete="current-password webauthn"><input id="new" autocomplete="new-password">
<input id="card" autocomplete="billing cc-number"><input id="csc" autocomplete="CC-CSC">
<input id="code" autocomplete="one-time-code">
<select id="month" autocomplete="cc-exp-month"><option>1<option>2</select>
<script>
  // The page shows this password, also after a restart.
  const shown = document.createElement('input');
  shown.type = 'password';
  shown.type = 'text';
  shown.id = 'shown';
  document.body.append(shown);
</script>"#;

fn run(driver: &Driver, session: &str, script: &str) -> Result<Value> {
    driver.post(
        session,
        "/execute/sync",
        json!({"script": script, "args": []}),
    )
}

/// The fields that have a value in the restored form, once it is there.
fn restored(driver: &Driver, session: &str) -> Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let windows = driver.request(
            reqwest::Method::GET,
            &format!("/session/{session}/window/handles"),
            json!({}),
        )?;
        for window in windows.as_array().context("No list of tabs")? {
            driver.post(session, "/window", json!({"handle": window}))?;
            let fields = run(
                driver,
                session,
                "return document.title === 'Synthetic form' && document.readyState === 'complete'
                    ? Array.from(document.querySelectorAll('input, select'))
                        .filter(field => field.value === 'synthetic' || field.value === '2')
                        .map(field => field.id)
                    : null;",
            )?;
            if !fields.is_null() {
                return Ok(fields);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("The tab with the form was not restored")
}

pub(super) fn check(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    downloads: &Path,
    fixture: &Fixture,
) -> Result<()> {
    let start = || driver.start_session(app, profile, downloads, BrowserMode::ManagedStandard);
    let session = start()?;
    driver.post(
        &session,
        "/url",
        json!({"url": fixture.url("/secret-fields")}),
    )?;
    run(
        driver,
        &session,
        r#"
        for (const field of document.querySelectorAll('input')) {
            field.value = 'synthetic';
            field.dispatchEvent(new Event('input', {bubbles: true}));
        }
        document.querySelector('#month').value = '2';
        "#,
    )?;
    // Leaving the page is what hands its fields to the tab's history.
    run(driver, &session, "history.pushState(null, '', '#next');")?;
    std::thread::sleep(Duration::from_secs(3));
    session.close()?;

    let session = start()?;
    let kept = restored(driver, &session)?;
    session.close()?;
    ensure!(
        kept == json!(["plain", "street", "month"]),
        "The browser saved these fields: {kept}"
    );
    Ok(())
}
