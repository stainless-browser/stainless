use crate::write_json;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use stainless_release::UpdateFeed;
use std::io::Read;
use std::path::Path;
use url::Url;

const FILE_NAME: &str = "mirrors.json";
pub const MAX_SETTING_BYTES: u64 = 16 * 1024;
const MAX_MIRRORS: usize = 8;

/// An HTTPS directory that the user trusts to serve copies of published previews.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mirror(Url);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Setting {
    schema_version: u32,
    mirrors: Vec<String>,
}

impl Mirror {
    pub fn parse(value: &str) -> Result<Self> {
        let mut url =
            Url::parse(value).with_context(|| format!("Mirror is not a full URL: {value}"))?;
        ensure!(
            url.scheme() == "https" && url.host_str().is_some(),
            "Mirrors must use HTTPS: {value}"
        );
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "Mirror URLs cannot contain a user name, password, query or fragment"
        );
        if !url.path().ends_with('/') {
            url.set_path(&format!("{}/", url.path()));
        }
        Ok(Self(url))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The feed of the newest preview on this mirror.
    pub fn feed_url(&self, name: &str) -> Result<Url> {
        Ok(self.0.join(name)?)
    }

    /// The address of one of a release's files. Validating the feed first keeps its tag a
    /// plain folder name; `name` must come from checked release metadata.
    pub fn file_url(&self, feed: &UpdateFeed, name: &str) -> Result<Url> {
        feed.validate()?;
        Ok(self.0.join(&format!("{}/{name}", feed.release_tag))?)
    }
}

/// Reads one mirror per line, in the order they are tried.
pub fn parse_lines(input: &str) -> Result<Vec<Mirror>> {
    let mut mirrors = Vec::new();
    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let mirror = Mirror::parse(line)?;
        if !mirrors.contains(&mirror) {
            mirrors.push(mirror);
        }
    }
    ensure!(
        mirrors.len() <= MAX_MIRRORS,
        "At most {MAX_MIRRORS} update mirrors are supported"
    );
    Ok(mirrors)
}

pub fn load(state: &Path) -> Result<Vec<Mirror>> {
    let path = state.join(FILE_NAME);
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("Cannot read the update mirrors"),
    };
    let mut bytes = Vec::new();
    // JSON adds a few bytes per mirror to what the user entered.
    let limit = 2 * MAX_SETTING_BYTES;
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "The update mirror setting is too large"
    );
    let setting: Setting = serde_json::from_slice(&bytes)
        .context("The update mirror setting is damaged. Save the mirrors again")?;
    ensure!(
        setting.schema_version == 1,
        "The update mirror setting has an unsupported version"
    );
    parse_lines(&setting.mirrors.join("\n"))
}

pub fn save(state: &Path, mirrors: &[Mirror]) -> Result<()> {
    write_json(
        &state.join(FILE_NAME),
        &Setting {
            schema_version: 1,
            mirrors: mirrors
                .iter()
                .map(|mirror| mirror.as_str().to_owned())
                .collect(),
        },
    )
    .context("Cannot save the update mirrors")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrors_are_https_directories_without_credentials() {
        assert_eq!(
            Mirror::parse("https://mirror.example/stainless")
                .unwrap()
                .feed_url(stainless_release::FEED_NAME)
                .unwrap()
                .as_str(),
            "https://mirror.example/stainless/stainless-preview.json"
        );
        for invalid in [
            "http://mirror.example/",
            "file:///tmp/mirror/",
            "mirror.example",
            "https://user@mirror.example/",
            "https://user:secret@mirror.example/",
            "https://mirror.example/?token=secret",
            "https://mirror.example/#part",
        ] {
            assert!(Mirror::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn setting_keeps_order_drops_repeats_and_refuses_damage() {
        let state = tempfile::tempdir().unwrap();
        assert_eq!(load(state.path()).unwrap(), []);
        let mirrors = parse_lines(
            "\n https://b.example/x \nhttps://a.example\nhttps://b.example/x/\nhttps://a.example:8443/\n",
        )
        .unwrap();
        assert_eq!(
            mirrors.iter().map(Mirror::as_str).collect::<Vec<_>>(),
            [
                "https://b.example/x/",
                "https://a.example/",
                "https://a.example:8443/"
            ]
        );
        save(state.path(), &mirrors).unwrap();
        assert_eq!(load(state.path()).unwrap(), mirrors);
        save(state.path(), &[]).unwrap();
        assert_eq!(load(state.path()).unwrap(), []);

        let many = (0..=MAX_MIRRORS)
            .map(|index| format!("https://m{index}.example/\n"))
            .collect::<String>();
        assert!(parse_lines(&many).is_err());
        for damaged in [
            "{",
            r#"{"schema_version":2,"mirrors":[]}"#,
            r#"{"schema_version":1,"mirrors":["http://a.example/"]}"#,
            r#"{"schema_version":1,"mirrors":[],"extra":1}"#,
        ] {
            std::fs::write(state.path().join(FILE_NAME), damaged).unwrap();
            assert!(load(state.path()).is_err(), "{damaged}");
        }
    }
}
