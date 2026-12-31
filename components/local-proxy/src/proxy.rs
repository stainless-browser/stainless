//! The HTTP proxy on this computer that the browser uses.

use base64::{Engine, engine::general_purpose::STANDARD};
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const MAX_HEAD: usize = 256 * 1024;
const MAX_HEADERS: usize = 256;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CLIENTS: usize = 1024;
const READ: usize = 16 * 1024;
/// These are about one connection, not about the request or its answer.
const HOP_HEADERS: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "upgrade",
    LABEL_HEADER,
];
/// Which requests may share a way through the network. The browser sets it, and no site sees it.
const LABEL_HEADER: &str = "stainless-circuit";
const MAX_LABEL: usize = 128;

/// Where the connections of the proxy go.
pub trait Network: Send + Sync + 'static {
    /// For messages to the user, after "Stainless" also the realm of the password.
    const NAME: &str;
    type Reader: Reader;
    type Writer: Writer;

    fn open(
        &self,
        to: &Destination,
    ) -> impl Future<Output = Result<Stream<Self::Reader, Self::Writer>, Failure>> + Send;
}

pub struct Destination {
    pub host: String,
    pub port: u16,
    pub label: Option<String>,
}

/// A connection to a site.
pub struct Stream<R, W> {
    pub reader: R,
    pub writer: W,
}

pub trait Reader: Send {
    /// `None` at the end that the other side chose.
    fn read(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>, Broken>> + Send;
}

/// Ends its direction of the connection when dropped.
pub trait Writer: Send {
    fn write(&mut self, chunk: &[u8]) -> impl Future<Output = Result<(), Broken>> + Send;
}

/// The connection broke, so what came before may not be complete.
#[derive(Debug, PartialEq, Eq)]
pub struct Broken;

/// Why there is no connection, for the page that the browser shows.
pub enum Failure {
    TimedOut(String),
    /// The network itself is not there.
    Unavailable(String),
    /// The site is not reached.
    Failed(String),
}

/// What the browser has to send, as other programs on this computer reach the proxy too.
/// Has no `Debug`, so that it does not end up in a log.
pub struct Password(Zeroizing<String>);

impl Password {
    /// `user` and `password` are for HTTP Basic authentication.
    pub fn new(user: &str, password: &str) -> Self {
        let pair = Zeroizing::new(format!("{user}:{password}"));
        Self(Zeroizing::new(STANDARD.encode(pair.as_bytes())))
    }

    fn allows(&self, header: &[u8]) -> bool {
        let Some((scheme, value)) = header.split_at_checked(6) else {
            return false;
        };
        scheme.eq_ignore_ascii_case(b"basic ")
            && aws_lc_rs::constant_time::verify_slices_are_equal(value, self.0.as_bytes()).is_ok()
    }
}

/// Answers until it is dropped or the listener fails.
pub async fn serve<N: Network>(
    listener: TcpListener,
    network: Arc<N>,
    password: Arc<Password>,
) -> std::io::Result<()> {
    let places = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut clients = tokio::task::JoinSet::new();
    loop {
        let place = places.clone().acquire_owned().await;
        let (client, from) = listener.accept().await?;
        while clients.try_join_next().is_some() {}
        if !from.ip().is_loopback() {
            continue;
        }
        let (network, password) = (network.clone(), password.clone());
        clients.spawn(async move {
            let _place = place;
            let _ = client.set_nodelay(true);
            handle(client, &*network, &password).await;
        });
    }
}

struct Target {
    to: Destination,
    /// What to send first. None for a connection that the proxy does not look into.
    head: Option<Vec<u8>>,
    body: u64,
}

enum Refusal {
    BadRequest,
    NeedsPassword,
    /// The browser asks for these only over connections that the proxy does not look into.
    Unsupported,
}

async fn handle<N: Network>(mut client: TcpStream, network: &N, password: &Password) {
    let mut buffer = Vec::new();
    let head = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client, &mut buffer)).await;
    let Ok(Some(length)) = head else {
        return;
    };
    let rest = buffer.split_off(length);
    let target = match read_request(&buffer, password) {
        Ok(target) => target,
        Err(refusal) => {
            let answer = match refusal {
                Refusal::BadRequest => answer("400 Bad Request", "The request is not valid.", ""),
                Refusal::Unsupported => answer(
                    "501 Not Implemented",
                    &format!("{} cannot send this request.", N::NAME),
                    "",
                ),
                Refusal::NeedsPassword => answer(
                    "407 Proxy Authentication Required",
                    "Only the browser that started this proxy can use it.",
                    &format!(
                        "Proxy-Authenticate: Basic realm=\"Stainless {}\"\r\n",
                        N::NAME
                    ),
                ),
            };
            let _ = client.write_all(answer.as_bytes()).await;
            return;
        }
    };
    let Target { to, head, body } = target;
    let stream = match network.open(&to).await {
        Ok(stream) => stream,
        Err(failure) => {
            let (status, reason) = match failure {
                Failure::TimedOut(reason) => ("504 Gateway Timeout", reason),
                Failure::Unavailable(reason) => ("503 Service Unavailable", reason),
                Failure::Failed(reason) => ("502 Bad Gateway", reason),
            };
            let answer = answer(status, &format!("{reason}."), "");
            let _ = client.write_all(answer.as_bytes()).await;
            return;
        }
    };
    // Lets the browser see that an answer is incomplete.
    let result = match head {
        None => pass_through(client, stream, &rest).await,
        Some(head) => pass_request(client, stream, &head, &rest, body).await,
    };
    let _ = result;
}

/// Returns how long the head is. `buffer` can have more than that.
async fn read_head(client: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<usize> {
    let mut seen: usize = 0;
    loop {
        if client.read_buf(buffer).await.ok()? == 0 {
            return None;
        }
        if let Some(end) = head_end(buffer, seen) {
            return Some(end);
        }
        if buffer.len() > MAX_HEAD {
            return None;
        }
        seen = buffer.len();
    }
}

fn head_end(buffer: &[u8], seen: usize) -> Option<usize> {
    let from = seen.saturating_sub(3);
    buffer[from..]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| from + at + 4)
}

fn read_request(head: &[u8], password: &Password) -> Result<Target, Refusal> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    if !matches!(request.parse(head), Ok(httparse::Status::Complete(_))) {
        return Err(Refusal::BadRequest);
    }
    let (Some(method), Some(target)) = (request.method, request.path) else {
        return Err(Refusal::BadRequest);
    };
    let allowed = request.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("proxy-authorization") && password.allows(header.value)
    });
    if !allowed {
        return Err(Refusal::NeedsPassword);
    }
    let label = read_label(request.headers)?;
    if method == "CONNECT" {
        let (host, port) = split_host(target, None).ok_or(Refusal::BadRequest)?;
        return Ok(Target {
            to: Destination { host, port, label },
            head: None,
            body: 0,
        });
    }
    let after = target
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("http://"))
        .map(|_| &target[7..])
        .ok_or(Refusal::BadRequest)?;
    let path_at = after.find(['/', '?']).unwrap_or(after.len());
    let (authority, path) = after.split_at(path_at);
    let (host, port) = split_host(authority, Some(80)).ok_or(Refusal::BadRequest)?;
    let mut body = None;
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Refusal::Unsupported);
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            let length = std::str::from_utf8(header.value).ok();
            let length = length
                .filter(|length| length.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|length| length.parse::<u64>().ok())
                .filter(|_| body.is_none());
            body = Some(length.ok_or(Refusal::BadRequest)?);
        }
    }
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut line = String::new();
    write!(line, "{method} {slash}{path} HTTP/1.1\r\n").map_err(|_| Refusal::BadRequest)?;
    Ok(Target {
        to: Destination { host, port, label },
        head: Some(with_one_connection(line.as_bytes(), request.headers)),
        body: body.unwrap_or(0),
    })
}

fn read_label(headers: &[httparse::Header]) -> Result<Option<String>, Refusal> {
    let mut labels = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case(LABEL_HEADER));
    let Some(label) = labels.next() else {
        return Ok(None);
    };
    std::str::from_utf8(label.value)
        .ok()
        .filter(|label| {
            (1..=MAX_LABEL).contains(&label.len())
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
        .filter(|_| labels.next().is_none())
        .map(|label| Some(label.to_owned()))
        .ok_or(Refusal::BadRequest)
}

/// The head for the other side, which may use the connection only for this one exchange.
fn with_one_connection(first_line: &[u8], headers: &[httparse::Header]) -> Vec<u8> {
    let mut head = first_line.to_vec();
    for header in headers.iter() {
        if HOP_HEADERS
            .iter()
            .any(|name| header.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        head.extend_from_slice(header.name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(header.value);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"Connection: close\r\n\r\n");
    head
}

fn split_host(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        // The colon of an IPv6 address is not one before a port.
        Some((host, port)) if !port.contains(']') => (host, Some(port)),
        _ => (authority, None),
    };
    let port = match port {
        Some(port) => port.parse().ok(),
        None => default_port,
    };
    let port = port.filter(|port| *port != 0)?;
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

fn answer(status: &str, text: &str, headers: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
}

async fn pass_through<R: Reader, W: Writer>(
    mut client: TcpStream,
    stream: Stream<R, W>,
    rest: &[u8],
) -> Result<(), Broken> {
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .map_err(|_| Broken)?;
    let Stream { reader, mut writer } = stream;
    writer.write(rest).await?;
    let (from, to) = client.into_split();
    let result = tokio::try_join!(upload(from, writer, None), download(reader, to, Vec::new()));
    result.map(|_| ())
}

async fn pass_request<R: Reader, W: Writer>(
    client: TcpStream,
    stream: Stream<R, W>,
    head: &[u8],
    rest: &[u8],
    body: u64,
) -> Result<(), Broken> {
    let Stream {
        mut reader,
        mut writer,
    } = stream;
    writer.write(head).await?;
    let ready = usize::try_from(body).unwrap_or(usize::MAX).min(rest.len());
    writer.write(&rest[..ready]).await?;
    let (from, mut to) = client.into_split();
    let left = body - ready as u64;
    let answer = async {
        let rest = pass_answer_heads(&mut reader, &mut to).await?;
        download(reader, to, rest).await
    };
    tokio::pin!(answer);
    let upload = upload(from, writer, Some(left));
    tokio::pin!(upload);
    // A site can answer before it has all of the request, and does not have to take the rest.
    tokio::select! {
        result = &mut answer => return result,
        result = &mut upload => { result?; }
    }
    answer.await
}

/// Passes the heads of the answer on, changed so that the browser does not send another request on
/// this connection. Returns the start of the body.
async fn pass_answer_heads(
    reader: &mut impl Reader,
    client: &mut OwnedWriteHalf,
) -> Result<Vec<u8>, Broken> {
    let mut buffer = Vec::new();
    let mut seen = 0;
    loop {
        let Some(end) = head_end(&buffer, seen) else {
            seen = buffer.len();
            if buffer.len() > MAX_HEAD {
                return Err(Broken);
            }
            buffer.extend(reader.read().await?.ok_or(Broken)?);
            continue;
        };
        let rest = buffer.split_off(end);
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut response = httparse::Response::new(&mut headers);
        let mut parser = httparse::ParserConfig::default();
        parser.allow_spaces_after_header_name_in_responses(true);
        let parsed = parser.parse_response(&mut response, &buffer);
        if !matches!(parsed, Ok(httparse::Status::Complete(_))) {
            return Err(Broken);
        }
        let status = response.code.ok_or(Broken)?;
        // Without the request to switch protocols, nothing else would understand what follows.
        if status == 101 {
            return Err(Broken);
        }
        let mut line = b"HTTP/1.1 ".to_vec();
        line.extend_from_slice(format!("{status} ").as_bytes());
        line.extend_from_slice(response.reason.unwrap_or_default().as_bytes());
        line.extend_from_slice(b"\r\n");
        let head = with_one_connection(&line, response.headers);
        client.write_all(&head).await.map_err(|_| Broken)?;
        if status >= 200 {
            return Ok(rest);
        }
        buffer = rest;
        seen = 0;
    }
}

/// Up to `left` bytes, or all.
async fn upload(
    mut client: OwnedReadHalf,
    mut writer: impl Writer,
    mut left: Option<u64>,
) -> Result<(), Broken> {
    let mut buffer = vec![0; READ];
    while left != Some(0) {
        let most = left.map_or(READ, |left| READ.min(usize::try_from(left).unwrap_or(READ)));
        let read = client.read(&mut buffer[..most]).await.map_err(|_| Broken)?;
        if read == 0 {
            // An unfinished request must not look like a finished one.
            return if left.is_some() { Err(Broken) } else { Ok(()) };
        }
        writer.write(&buffer[..read]).await?;
        left = left.map(|left| left - read as u64);
    }
    if left.is_some() {
        // Ending this direction could look like a cancelled request to the site. It stays open until
        // the answer is complete or the browser gives up.
        while client.read(&mut buffer).await.is_ok_and(|read| read > 0) {}
        return Err(Broken);
    }
    Ok(())
}

async fn download(
    mut reader: impl Reader,
    mut client: OwnedWriteHalf,
    first: Vec<u8>,
) -> Result<(), Broken> {
    client.write_all(&first).await.map_err(|_| Broken)?;
    loop {
        match reader.read().await {
            Ok(Some(chunk)) => client.write_all(&chunk).await.map_err(|_| Broken)?,
            Ok(None) => return client.shutdown().await.map_err(|_| Broken),
            Err(Broken) => {
                // Resets the connection instead of ending it, so that the browser notices.
                let _ = client.as_ref().set_zero_linger();
                // Dropping it would send a normal end first.
                client.forget();
                return Err(Broken);
            }
        }
    }
}
