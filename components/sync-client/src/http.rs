use anyhow::{Context, Result, bail, ensure};
use reqwest::blocking::{Client, Response};
use reqwest::redirect::Policy;
use reqwest::{Certificate, Method, StatusCode};
use stainless_sync::{Authorization, Id, Request, SecretKeys, to_hex};
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

/// Longer than the server waits for news.
const TIMEOUT: Duration = Duration::from_secs(90);
/// More than any answer: a snapshot of 32 MiB with its padding.
const MAX_ANSWER: u64 = 40 * 1024 * 1024;

pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

/// The server at the address that the user entered.
pub struct Server {
    url: String,
    client: Client,
}

pub struct Reply {
    status: StatusCode,
    body: Vec<u8>,
}

impl Reply {
    fn read(response: Response) -> Result<Self> {
        let status = response.status();
        let mut body = Vec::new();
        response.take(MAX_ANSWER + 1).read_to_end(&mut body)?;
        ensure!(body.len() as u64 <= MAX_ANSWER, "The server sent too much");
        Ok(Self { status, body })
    }

    /// The device has to fetch something first.
    pub fn is_outdated(&self) -> bool {
        self.status == StatusCode::CONFLICT
    }

    pub fn done(self) -> Result<Vec<u8>> {
        if self.status.is_success() {
            return Ok(self.body);
        }
        // The text is from the server, so no control characters reach the terminal.
        let text: String = String::from_utf8_lossy(&self.body)
            .chars()
            .filter(|character| !character.is_control())
            .take(200)
            .collect();
        bail!("The server refused with {}: {text}", self.status)
    }
}

impl Server {
    /// `certificate` is a PEM file of an authority that this computer does not know.
    pub fn new(url: &str, certificate: Option<&[u8]>) -> Result<Self> {
        let parsed = Url::parse(url).context("The address of the server is wrong")?;
        let origin = parsed.origin().ascii_serialization();
        ensure!(
            parsed.as_str() == format!("{origin}/"),
            "The address of the server can only have a scheme, a host and a port"
        );
        let local = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        ensure!(
            parsed.scheme() == "https" || parsed.scheme() == "http" && local,
            "The server needs https"
        );
        let mut client = Client::builder().timeout(TIMEOUT).redirect(Policy::none());
        if let Some(certificate) = certificate {
            client = client.tls_certs_merge(Certificate::from_pem_bundle(certificate)?);
        }
        Ok(Self {
            url: origin,
            client: client.build()?,
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    fn send(
        &self,
        method: Method,
        path: &str,
        authorization: Option<String>,
        body: Vec<u8>,
    ) -> Result<Reply> {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.url))
            .body(body);
        if let Some(authorization) = authorization {
            request = request.header("Authorization", authorization);
        }
        let response = request.send().context("Cannot reach the server")?;
        Reply::read(response)
    }

    pub fn request(
        &self,
        keys: &SecretKeys,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Reply> {
        let request = Request {
            server: &self.url,
            method: method.as_str(),
            path,
            body: &body,
        };
        let authorization = Authorization::new(keys, &request, unix_seconds())?.to_header();
        self.send(method, path, Some(authorization), body)
    }

    pub fn create_group(&self, invitation: &str, entry: Vec<u8>) -> Result<()> {
        let authorization = format!("Stainless-Invitation {invitation}");
        self.send(Method::POST, "/v1/group", Some(authorization), entry)?
            .done()?;
        Ok(())
    }

    pub fn put_message(&self, mailbox: &Id, side: &str, message: Vec<u8>) -> Result<()> {
        let path = format!("/v1/pairing/{}/{side}", to_hex(mailbox));
        let reply = self.send(Method::PUT, &path, None, message)?;
        ensure!(
            reply.status != StatusCode::NOT_FOUND,
            "The code is wrong or too old"
        );
        reply.done()?;
        Ok(())
    }

    pub fn read_message(&self, mailbox: &Id, side: &str, wait: u64) -> Result<Option<Vec<u8>>> {
        let path = format!("/v1/pairing/{}/{side}?wait={wait}", to_hex(mailbox));
        let reply = self.send(Method::GET, &path, None, Vec::new())?;
        ensure!(reply.status != StatusCode::NOT_FOUND, "The code is too old");
        let is_there = reply.status != StatusCode::NO_CONTENT;
        let message = reply.done()?;
        Ok(is_there.then_some(message))
    }
}
