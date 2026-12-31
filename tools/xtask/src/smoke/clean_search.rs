//! Clean search results, on synthetic pages built like the ones of a search engine.

use super::{BrowserMode, Driver, Fixture, check_network_log, read_network_log, requests_to_host};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::path::Path;
use std::time::{Duration, Instant};

/// One of Google's own names, which the browser finds on this Mac here.
pub(super) const HOST: &str = "www.google.fr";

/// The AI answer comes late and has no lasting name, only a heading.
pub(super) const RESULTS: &str = r#"<!doctype html><title>Synthetic results</title>
<form role="search"><textarea></textarea></form>
<div id="rcnt">
  <div id="tads"><p id="ad">Synthetic ad</p></div>
  <div id="rso">
    <a id="result" ping="/ping" href="/"><h3>Synthetic result</h3></a>
    <div data-initq="x"><p id="suggestion">Synthetic question</p></div>
  </div>
</div>
<script>
  setTimeout(() => {
    document.querySelector('#rcnt').insertAdjacentHTML('afterbegin',
        '<div><div><h1>AI Overview</h1></div><p id="answer">Synthetic answer</p></div>');
  }, 300);
</script>"#;

/// A layout that the rules do not know.
pub(super) const UNKNOWN: &str = r#"<!doctype html><title>Synthetic results</title>
<div id="tads"><p id="ad">Synthetic ad</p></div><p id="result">Synthetic result</p>"#;

struct Page<'a> {
    driver: &'a Driver,
    session: &'a str,
}

impl Page<'_> {
    fn run(&self, script: &str) -> Result<Value> {
        self.driver.post(
            self.session,
            "/execute/sync",
            json!({"script": script, "args": []}),
        )
    }

    /// Waits until exactly these parts of the page are visible.
    fn shows(&self, visible: &[&str], why: &str) -> Result<()> {
        let expected = json!(visible);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let shown = self.run(
                "return [...document.querySelectorAll('p[id],a[id]')]
                     .filter(e => e.getClientRects().length).map(e => e.id).sort();",
            )?;
            if shown == expected {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "{why}: visible are {shown}, not {expected}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

pub(super) fn check(
    driver: &Driver,
    app: &Path,
    profile: &Path,
    downloads: &Path,
    fixture: &Fixture,
) -> Result<()> {
    let session = driver.start_session(app, profile, downloads, BrowserMode::Standard)?;
    let page = Page {
        driver,
        session: &session,
    };
    let origin = format!("http://{HOST}:{}", fixture.address.port());
    let open =
        |path: &str| driver.post(&session, "/url", json!({"url": format!("{origin}{path}")}));

    open("/search?q=results")?;
    page.run(
        "return new Promise(done => (function wait() {
             document.querySelector('#answer') ? done(true) : setTimeout(wait, 50);
         })());",
    )?;
    page.shows(&["result"], "The results page is not clean")?;

    page.run(&format!(
        "const link = document.querySelector('#result');
         link.href = '/url?q=' + encodeURIComponent('{}');
         link.click();",
        fixture.url("/normal")
    ))?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while page.run("return location.href;")? != json!(fixture.url("/normal")) {
        ensure!(Instant::now() < deadline, "The result did not open");
        std::thread::sleep(Duration::from_millis(100));
    }

    // Pictures and other pages of the search engine stay as they are.
    open("/search?q=results&udm=2")?;
    page.shows(
        &["ad", "answer", "result", "suggestion"],
        "A page without web results was changed",
    )?;

    open("/search?q=unknown")?;
    page.shows(
        &["ad", "result"],
        "A page that the rules do not know was not shown as it is",
    )?;

    driver.post(&session, "/url", json!({"url": "chrome://settings/search"}))?;
    driver.post(
        &session,
        "/execute/async",
        json!({"script": r#"
            const done = arguments[0];
            const find = (selector, root = document) => {
                const found = root.querySelector(selector);
                if (found) return found;
                for (const element of root.querySelectorAll('*')) {
                    const inside = element.shadowRoot && find(selector, element.shadowRoot);
                    if (inside) return inside;
                }
                return null;
            };
            (function wait() {
                const toggle = find('#cleanResults');
                if (!toggle?.checked) return setTimeout(wait, 50);
                toggle.click();
                setTimeout(() => done(toggle.checked), 200);
            })();
        "#, "args": []}),
    )?;
    open("/search?q=results")?;
    page.shows(
        &["ad", "answer", "result", "suggestion"],
        "The setting does not turn cleaning off",
    )?;
    session.close()?;

    check_network_log(profile)?;
    let requests = requests_to_host(&read_network_log(profile)?, HOST)?;
    ensure!(
        requests.iter().any(|url| url.contains("/search?q=results")),
        "NetLog does not show the results page: {requests:?}"
    );
    ensure!(
        !requests
            .iter()
            .any(|url| url.contains("/url?") || url.contains("/ping")),
        "The search engine was told about the click: {requests:?}"
    );
    Ok(())
}
