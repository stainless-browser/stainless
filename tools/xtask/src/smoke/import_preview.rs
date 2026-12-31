//! Imports from a made-up profile of another browser, which shows a preview first.

use super::always_incognito::{Browser, FIND, rows};
use super::{BrowserMode, Driver, Session, check_network_log};
use crate::{Workspace, output};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const BOOKMARKS: &str = r#"{"roots": {
    "bookmark_bar": {"name": "Bar", "type": "folder", "children": [
        {"type": "url", "name": "Made-up news", "url": "https://news.test/"}
    ]},
    "other": {"name": "Other", "type": "folder", "children": []}
}}"#;

fn sql(database: &Path, commands: &str) -> Result<()> {
    output(Command::new("/usr/bin/sqlite3").arg(database).arg(commands)).map(drop)
}

fn create_source(home: &Path) -> Result<()> {
    let source = home.join("Library/Application Support/Google/Chrome/Default");
    fs::create_dir_all(&source)?;
    fs::write(source.join("Bookmarks"), BOOKMARKS)?;
    sql(
        &source.join("History"),
        "CREATE TABLE urls (url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
         INSERT INTO urls SELECT 'https://visited.test/', 'Visited', 2, 1, (unixepoch() - 60 + 11644473600) * 1000000, 0;",
    )?;
    sql(
        &source.join("Web Data"),
        "CREATE TABLE autofill (name TEXT, value TEXT, count INTEGER, date_created INTEGER, date_last_used INTEGER);
         INSERT INTO autofill SELECT 'city', 'Exampleville', 1, unixepoch() - 60, unixepoch() - 60;",
    )
}

/// Opens the dialog and returns what the preview says, by the ID of the checkbox.
fn preview(browser: &Browser) -> Result<serde_json::Value> {
    browser.driver.post(
        browser.session,
        "/url",
        json!({"url": "chrome://settings/importData"}),
    )?;
    wait(browser, "find('#browserSelect')?.options.length > 1")?;
    // The page must not be able to skip the preview.
    run(
        browser,
        "chrome.send('importData', [0, {import_dialog_history: true,
            import_dialog_bookmarks: true, import_dialog_saved_passwords: false,
            import_dialog_search_engine: false, import_dialog_autofill_form_data: true}]);",
    )?;
    browser.click("find('#import')")?;
    wait(browser, "find('#importDialogHistory')?.subLabel")?;
    run(
        browser,
        "return Object.fromEntries(['History', 'Bookmarks', 'AutofillFormData'].map(
            name => [name, find('#importDialog' + name).subLabel]));",
    )
}

fn run(browser: &Browser, script: &str) -> Result<serde_json::Value> {
    browser.driver.post(
        browser.session,
        "/execute/sync",
        json!({"script": format!("{FIND}\n{script}"), "args": []}),
    )
}

fn wait(browser: &Browser, condition: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while run(browser, &format!("return !!({condition});"))? != true {
        ensure!(
            Instant::now() < deadline,
            "The import dialog did not get to: {condition}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn check_profile(profile: &Path, imported: bool) -> Result<()> {
    let default = profile.join("Default");
    let bookmarks = ["Bookmarks", "AccountBookmarks"]
        .iter()
        .filter_map(|name| fs::read_to_string(default.join(name)).ok())
        .any(|text| text.contains("https://news.test/"));
    let count =
        |file: &str, query: &str| -> Result<bool> { Ok(rows(&default.join(file), query)? == "1") };
    let history = count(
        "History",
        "SELECT count(*) FROM urls WHERE url = 'https://visited.test/';",
    )?;
    let form = count(
        "Web Data",
        "SELECT count(*) FROM autofill WHERE value = 'Exampleville';",
    )?;
    ensure!(
        [bookmarks, history, form] == [imported; 3],
        "Bookmarks, history and form entries in the profile: {bookmarks}, {history}, {form}. All should be {imported}"
    );
    Ok(())
}

pub(super) fn check(workspace: &Workspace, app: &Path, folder: &Path) -> Result<()> {
    fs::create_dir(folder)?;
    let (profile, downloads) = (folder.join("profile"), folder.join("downloads"));
    fs::create_dir(&downloads)?;
    let mut created = Ok(());
    // With HOME alone, macOS still gives the browser the real Library folder.
    let driver = Driver::start_with(workspace, &folder.join("driver.log"), |command, home| {
        command.env("CFFIXED_USER_HOME", home);
        created = create_source(home);
    })?;
    created.context("Could not create the made-up browser profile")?;
    let start = || -> Result<Session> {
        driver.start_session(app, &profile, &downloads, BrowserMode::Standard)
    };

    let session = start()?;
    let found = preview(&Browser {
        driver: &driver,
        session: &session,
    })?;
    ensure!(
        found
            == json!({
                "History": "1 found, such as visited.test",
                "Bookmarks": "1 found, such as Made-up news",
                "AutofillFormData": "1 found, such as city"
            }),
        "The preview shows {found}"
    );
    session.close()?;
    check_profile(&profile, false)?;

    let session = start()?;
    let browser = Browser {
        driver: &driver,
        session: &session,
    };
    preview(&browser)?;
    browser.click("find('#import')")?;
    wait(&browser, "find('#done') && !find('#done').hidden")?;
    session.close()?;
    check_profile(&profile, true)?;
    check_network_log(&profile)
}
