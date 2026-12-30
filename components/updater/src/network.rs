use crate::mirrors::Mirror;
use crate::patch;
use crate::trust::Trust;
use anyhow::{Context, Result, bail, ensure};
use reqwest::blocking::{Client, Response};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::redirect::Policy;
use serde::Deserialize;
use stainless_release::{
    API_ROOT, MAX_METADATA_BYTES, PATCHES_NAME, Product, REPOSITORY_ID, SIGNED_FEED_NAME,
    UpdateFeed, WEB_ROOT, preview_tag_version, validate_api_url, validate_asset_url,
    validate_redirect, validate_web_url, verify_asset, web_download_url,
};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

const KEYCHAIN_SERVICE: &str = "dev.stainless.browser.preview-updates";
const KEYCHAIN_ACCOUNT: &str = "github-read-token";
#[cfg(target_os = "macos")]
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

#[derive(Clone, Debug, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: Url,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<ReleaseAsset>,
}

pub struct PreviewClient {
    client: Client,
    // Separate, so that a mirror gets neither GitHub's redirect allowlist nor its token.
    mirror_client: Client,
    token: Option<Zeroizing<String>>,
    trust: Trust,
}

/// What this Mac already has.
pub struct Installed<'a> {
    pub product: &'a Product,
    pub app: &'a Path,
    pub os_version: &'a str,
    /// An intact update that waits for a restart.
    pub staged: Option<&'a UpdateFeed>,
}

/// A newer preview, and where its files are.
#[derive(Debug)]
struct Found {
    feed: UpdateFeed,
    asset: ReleaseAsset,
    /// Set by the REST API, which gives every file its own address.
    assets: Option<Vec<ReleaseAsset>>,
}

#[derive(Debug)]
pub enum Payload {
    /// The full ZIP, which matches its feed.
    Package(PathBuf),
    /// A folder with the new app, built from the installed one, and the size of the download.
    Patched(PathBuf, u64),
    /// Nothing was downloaded, because this update is already waiting for a restart.
    Staged,
}

#[derive(Debug)]
pub struct Update {
    pub feed: UpdateFeed,
    pub payload: Payload,
    pub mirror: Option<Mirror>,
}

#[derive(Debug)]
pub struct Check {
    pub update: Option<Update>,
    /// Why each source tried before the one that answered did not.
    pub failures: Vec<String>,
}

/// Returns the optional user-provided GitHub token. Public releases need none.
pub fn token() -> Result<Option<Zeroizing<String>>> {
    #[cfg(target_os = "macos")]
    {
        let bytes = match security_framework::passwords::get_generic_password(
            KEYCHAIN_SERVICE,
            KEYCHAIN_ACCOUNT,
        ) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(error) if error.code() == ERR_SEC_ITEM_NOT_FOUND => return Ok(None),
            Err(error) => {
                return Err(error).context(
                    "Cannot read the optional GitHub update token from the macOS Keychain. Remove it from the Stainless Updates menu to check anonymously",
                );
            }
        };
        Ok(Some(Zeroizing::new(
            String::from_utf8(bytes.to_vec()).context("Keychain credential is not UTF-8")?,
        )))
    }
    #[cfg(not(target_os = "macos"))]
    anyhow::bail!("Automatic updates currently require the macOS Keychain")
}

pub fn save_token(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= 4096 && !value.contains(char::is_whitespace),
        "Expected a nonempty scoped GitHub token, without whitespace"
    );
    #[cfg(target_os = "macos")]
    security_framework::passwords::set_generic_password(
        KEYCHAIN_SERVICE,
        KEYCHAIN_ACCOUNT,
        value.as_bytes(),
    )
    .context("Cannot save update authorization in the macOS Keychain")?;
    #[cfg(not(target_os = "macos"))]
    anyhow::bail!("Automatic updates currently require the macOS Keychain");
    Ok(())
}

pub fn delete_token() -> Result<()> {
    #[cfg(target_os = "macos")]
    match security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
    {
        Err(error) if error.code() != ERR_SEC_ITEM_NOT_FOUND => {
            return Err(error)
                .context("Cannot remove the update credential from the macOS Keychain");
        }
        _ => {}
    }
    #[cfg(not(target_os = "macos"))]
    anyhow::bail!("Automatic updates currently require the macOS Keychain");
    Ok(())
}

impl PreviewClient {
    fn client_builder() -> reqwest::blocking::ClientBuilder {
        Client::builder()
            .https_only(true)
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(3600))
            .user_agent("Stainless-Preview-Updater/1")
    }

    fn github_redirects() -> Policy {
        Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 || validate_redirect(attempt.url()).is_err() {
                attempt.error("Untrusted or excessive update redirect")
            } else {
                attempt.follow()
            }
        })
    }

    fn mirror_redirects() -> Policy {
        Policy::custom(|attempt| {
            let same_origin = attempt
                .previous()
                .first()
                .is_some_and(|first| first.origin() == attempt.url().origin());
            if attempt.previous().len() >= 5 || !same_origin {
                attempt.error("Mirror redirected to another origin or too often")
            } else {
                attempt.follow()
            }
        })
    }

    pub fn new(token: Option<Zeroizing<String>>, trust: Trust) -> Result<Self> {
        let build = |redirects| {
            Self::client_builder()
                .redirect(redirects)
                .build()
                .context("Cannot initialize validated HTTPS networking")
        };
        Ok(Self {
            client: build(Self::github_redirects())?,
            mirror_client: build(Self::mirror_redirects())?,
            token,
            trust,
        })
    }

    fn get(&self, url: &Url, binary: bool) -> Result<Response> {
        let web = url.host_str() == Some("github.com");
        if web {
            validate_web_url(url)?;
        } else {
            validate_api_url(url)?;
            if binary {
                validate_asset_url(url)?;
            }
        }
        let mut headers = HeaderMap::new();
        if let Some(token) = self.token.as_ref().filter(|_| !web) {
            let mut authorization = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
                .context("Invalid update authorization")?;
            authorization.set_sensitive(true);
            headers.insert(AUTHORIZATION, authorization);
        }
        headers.insert(
            ACCEPT,
            HeaderValue::from_static(match (binary, web) {
                (true, _) => "application/octet-stream",
                (false, true) => "application/atom+xml",
                (false, false) => "application/vnd.github+json",
            }),
        );
        let response = self.client.get(url.clone()).headers(headers).send()
            .map_err(|_| anyhow::anyhow!("HTTPS request failed. Check connectivity, system certificates, and release access"))?;
        let status = response.status();
        if !status.is_success() {
            ensure!(
                status.as_u16() != 404 || !url.path().ends_with(SIGNED_FEED_NAME),
                "The newest preview has no signed update feed, so it was not installed. Wait for a signed release"
            );
            let rate_limited = status.as_u16() == 429
                || response
                    .headers()
                    .get("x-ratelimit-remaining")
                    .is_some_and(|remaining| remaining == "0");
            anyhow::bail!(
                "{}",
                http_failure(status.as_u16(), self.token.is_some(), rate_limited)
            );
        }
        Ok(response)
    }

    /// Finds the newest preview. Anonymous checks use github.com's release feed so that
    /// other anonymous API clients on the network cannot exhaust the updater's quota; a
    /// token selects the REST API, which private forks need.
    fn discover(&self, current: &Product, os_version: &str) -> Result<Option<Found>> {
        if self.token.is_some() {
            self.discover_api(current, os_version)
        } else {
            self.discover_web(current, os_version)
        }
    }

    fn discover_web(&self, current: &Product, os_version: &str) -> Result<Option<Found>> {
        let url = Url::parse(&format!("{WEB_ROOT}/releases.atom"))?;
        let atom = String::from_utf8(bounded_body(self.get(&url, false)?)?)
            .context("Malformed or incomplete update metadata")?;
        let Some(tag) = newest_feed_tag(&atom, current)? else {
            return Ok(None);
        };
        let feed_url = web_download_url(&tag, self.trust.feed_name())?;
        let feed = self
            .trust
            .read(&bounded_body(self.get(&feed_url, true)?)?)?;
        accept_feed(&feed, &tag, current, os_version)?;
        let asset = ReleaseAsset {
            url: web_download_url(&tag, &feed.asset.name)?,
            name: feed.asset.name.clone(),
            size: feed.asset.size,
        };
        Ok(Some(Found {
            feed,
            asset,
            assets: None,
        }))
    }

    fn discover_api(&self, current: &Product, os_version: &str) -> Result<Option<Found>> {
        let url = Url::parse(&format!("{API_ROOT}/releases?per_page=100"))?;
        let releases: Vec<GitHubRelease> = bounded_json(self.get(&url, false)?)?;
        // The API does not promise an order, and versions in between are skipped.
        let Some(release) = releases
            .into_iter()
            .filter(|release| !release.draft && release.prerelease)
            .filter_map(|release| Some((preview_tag_version(&release.tag_name)?, release)))
            .filter(|(version, _)| *version > current.version)
            .max_by(|left, right| left.0.cmp(&right.0))
            .map(|(_, release)| release)
        else {
            return Ok(None);
        };
        let metadata = find_asset(&release.assets, self.trust.feed_name()).context(
            "Newer preview is missing its update feed; publisher must repair the release",
        )?;
        ensure!(
            metadata.size <= MAX_METADATA_BYTES,
            "Update feed is too large"
        );
        let feed = self
            .trust
            .read(&bounded_body(self.get(&metadata.url, true)?)?)?;
        accept_feed(&feed, &release.tag_name, current, os_version)?;
        let asset = find_asset(&release.assets, &feed.asset.name)
            .context("Update payload is missing from the release")?
            .clone();
        validate_asset_url(&asset.url)?;
        ensure!(
            asset.size == feed.asset.size,
            "Release asset size does not match the feed"
        );
        Ok(Some(Found {
            feed,
            asset,
            assets: Some(release.assets),
        }))
    }

    /// Fetches one of a release's files from GitHub.
    fn get_file(&self, found: &Found, name: &str) -> Result<Response> {
        let url = match &found.assets {
            Some(assets) => find_asset(assets, name)
                .with_context(|| format!("The release has no {name}"))?
                .url
                .clone(),
            None => web_download_url(&found.feed.release_tag, name)?,
        };
        self.get(&url, true)
    }

    /// Builds the new app from the installed one, or returns `None` if the release has no
    /// patch for this version. `fetch` gets one of the release's files by its name.
    fn patched(
        &self,
        installed: &Installed,
        feed: &UpdateFeed,
        directory: &Path,
        fetch: impl Fn(&str) -> Result<Response>,
    ) -> Result<Option<Payload>> {
        if !self.trust.requires_signature() {
            return Ok(None);
        }
        let patches = self
            .trust
            .read_patches(&bounded_body(fetch(PATCHES_NAME)?)?, feed)?;
        let Some(patch) = patches
            .into_iter()
            .find(|patch| patch.from == *installed.product)
        else {
            return Ok(None);
        };
        let work = tempfile::tempdir_in(directory)?;
        let download = work.path().join("update.patch");
        save(fetch(&patch.asset.name)?, patch.asset.size, &download)?;
        verify_asset(&download, &patch.asset)?;
        let app = tempfile::tempdir_in(directory)?;
        patch::apply(installed.app, &feed.release, &download, app.path())?;
        Ok(Some(Payload::Patched(app.keep(), patch.asset.size)))
    }

    /// Prefers what is already staged, then a patch, then the full package `payload`.
    fn obtain(
        &self,
        installed: &Installed,
        feed: &UpdateFeed,
        payload: PathBuf,
        fetch: impl Fn(&str) -> Result<Response>,
        fetch_package: impl FnOnce() -> Result<Response>,
    ) -> Result<Payload> {
        if installed.staged == Some(feed) {
            return Ok(Payload::Staged);
        }
        let directory = payload.parent().context("Missing download folder")?;
        match self.patched(installed, feed, directory, fetch) {
            Ok(Some(patched)) => return Ok(patched),
            Ok(None) => {}
            // The full package does not depend on anything that can go wrong with a patch.
            Err(error) => {
                eprintln!("Stainless updater: downloading the full update, not a patch: {error:#}");
            }
        }
        save(fetch_package()?, feed.asset.size, &payload)?;
        verify_asset(&payload, &feed.asset)?;
        Ok(Payload::Package(payload))
    }

    /// Checks GitHub first and tries each mirror in order only if the sources before it
    /// failed. Once GitHub has announced a release, a mirror can supply only that payload.
    pub fn check(
        &self,
        installed: &Installed,
        mirrors: &[Mirror],
        directory: &Path,
        accept_build: impl Fn(u64) -> Result<()>,
    ) -> Result<Check> {
        let (current, os_version) = (installed.product, installed.os_version);
        let mut announced = None;
        let github = self
            .discover(current, os_version)
            .and_then(|found| match found {
                None => Ok(None),
                Some(found) => {
                    announced = Some(found.feed.clone());
                    accept_build(found.feed.release.build)?;
                    let payload = self.obtain(
                        installed,
                        &found.feed,
                        directory.join("update.zip"),
                        |name| self.get_file(&found, name),
                        || self.get(&found.asset.url, true),
                    )?;
                    Ok(Some(Update {
                        feed: found.feed,
                        payload,
                        mirror: None,
                    }))
                }
            });
        let error = match github {
            Ok(update) => {
                return Ok(Check {
                    update,
                    failures: Vec::new(),
                });
            }
            Err(error) => error,
        };
        if mirrors.is_empty() {
            return Err(error);
        }
        if let Some(feed) = &announced {
            accept_build(feed.release.build)?;
        }
        let mut failures = vec![format!("GitHub: {error:#}")];
        for (index, mirror) in mirrors.iter().enumerate() {
            let result = self
                .mirror_feed(mirror, announced.as_ref(), current, os_version)
                .and_then(|feed| {
                    let Some(feed) = feed else { return Ok(None) };
                    accept_build(feed.release.build)?;
                    let fetch = |name: &str| self.get_mirror(&mirror.file_url(&feed, name)?);
                    let payload = self.obtain(
                        installed,
                        &feed,
                        directory.join(format!("mirror-{index}.zip")),
                        fetch,
                        || fetch(&feed.asset.name),
                    )?;
                    Ok(Some(Update {
                        feed,
                        payload,
                        mirror: Some(mirror.clone()),
                    }))
                });
            match result {
                Ok(update) => return Ok(Check { update, failures }),
                Err(error) => failures.push(format!("{}: {error:#}", mirror.as_str())),
            }
        }
        bail!("No update source worked. {}", failures.join(" | "))
    }

    fn mirror_feed(
        &self,
        mirror: &Mirror,
        announced: Option<&UpdateFeed>,
        current: &Product,
        os_version: &str,
    ) -> Result<Option<UpdateFeed>> {
        if let Some(feed) = announced {
            return Ok(Some(feed.clone()));
        }
        let url = mirror.feed_url(self.trust.feed_name())?;
        let feed = self.trust.read(&bounded_body(self.get_mirror(&url)?)?)?;
        offered(feed, current, os_version, "mirror")
    }

    fn get_mirror(&self, url: &Url) -> Result<Response> {
        let response = self.mirror_client.get(url.clone()).send().map_err(|_| {
            anyhow::anyhow!(
                "HTTPS request failed. Check the mirror's address, certificate and redirects"
            )
        })?;
        let status = response.status();
        ensure!(
            status.is_success(),
            "The mirror returned HTTP {}",
            status.as_u16()
        );
        Ok(response)
    }
}

/// Returns the feed if it is an upgrade, or `None` if it is the installed version. `source`
/// names what offered it.
pub(crate) fn offered(
    feed: UpdateFeed,
    current: &Product,
    os_version: &str,
    source: &str,
) -> Result<Option<UpdateFeed>> {
    feed.validate()?;
    if feed.release == *current {
        return Ok(None);
    }
    ensure!(
        feed.release.version >= current.version,
        "This {source} is out of date: it offers {}, older than the installed {}",
        feed.release.version,
        current.version
    );
    feed.validate_upgrade(current, os_version)?;
    Ok(Some(feed))
}

pub(crate) fn save(source: impl Read, size: u64, destination: &Path) -> Result<()> {
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let count = std::io::copy(&mut source.take(size + 1), &mut file)
        .context("Update download interrupted; the installed browser has not been changed")?;
    ensure!(
        count == size,
        "Update download was truncated or exceeded the declared size"
    );
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn find_asset<'a>(assets: &'a [ReleaseAsset], name: &str) -> Option<&'a ReleaseAsset> {
    assets.iter().find(|asset| asset.name == name)
}

fn accept_feed(feed: &UpdateFeed, tag: &str, current: &Product, os_version: &str) -> Result<()> {
    feed.validate_upgrade(current, os_version)?;
    ensure!(
        feed.release_tag == tag,
        "Feed belongs to a different release"
    );
    Ok(())
}

/// Returns the newest preview tag in this repository's Atom release feed that is newer
/// than `current`. Entries are identified by the numeric repository ID, which survives
/// renames; drafts never appear in the public feed.
fn newest_feed_tag(atom: &str, current: &Product) -> Result<Option<String>> {
    ensure!(
        atom.contains("<feed") && atom.contains("</feed>"),
        "Malformed or incomplete update metadata"
    );
    let marker = format!("<id>tag:github.com,2008:Repository/{REPOSITORY_ID}/");
    Ok(atom
        .split(marker.as_str())
        .skip(1)
        .filter_map(|rest| rest.split_once("</id>").map(|(tag, _)| tag))
        .filter_map(|tag| preview_tag_version(tag).map(|version| (version, tag)))
        .filter(|(version, _)| *version > current.version)
        .max_by(|left, right| left.0.cmp(&right.0))
        .map(|(_, tag)| tag.to_owned()))
}

fn http_failure(status: u16, authenticated: bool, rate_limited: bool) -> String {
    let advice = match (authenticated, rate_limited, status) {
        (false, true, _) => {
            "GitHub is limiting anonymous requests from this network. Updates retry automatically; an optional read-only GitHub token avoids the shared anonymous limit"
        }
        (true, true, _) => {
            "GitHub's API rate limit for this token is exhausted. Updates retry automatically"
        }
        (false, false, 401 | 403 | 404) => {
            "Anonymous access to the release repository was refused. A private fork needs an optional read-only GitHub token from the Stainless Updates menu"
        }
        (true, false, 401 | 403 | 404) => {
            "Check the optional token's read-only Contents permission and repository access, or remove it to check anonymously"
        }
        _ => "Retry later",
    };
    format!("Update server returned HTTP {status}. {advice}; browsing is unaffected")
}

fn bounded_body(response: Response) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    response
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut data)
        .context("Metadata download interrupted")?;
    ensure!(
        data.len() as u64 <= MAX_METADATA_BYTES,
        "Update metadata exceeds the size limit"
    );
    Ok(data)
}

fn bounded_json<T: serde::de::DeserializeOwned>(response: Response) -> Result<T> {
    serde_json::from_slice(&bounded_body(response)?)
        .context("Malformed or incomplete update metadata")
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) mod tests;
