//! What a third party can use to follow someone from one website to another.

use super::{BLOCKER_TEST_HOST, BrowserMode, Driver, check_network_log};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// A request, the connection it came on, and its cookies.
#[derive(Clone, Debug)]
struct Seen {
    path: String,
    connection: SocketAddr,
    cookies: String,
}

/// Keeps connections open, so that the browser can use them again.
struct Server {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    stopping: Arc<AtomicBool>,
}

impl Server {
    fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let server = Self {
            address: listener.local_addr()?,
            seen: Arc::default(),
            stopping: Arc::default(),
        };
        let (seen, stopping) = (server.seen.clone(), server.stopping.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                let seen = seen.clone();
                // Ends when the browser closes the connection.
                std::thread::spawn(move || {
                    if let Err(error) = serve(stream, &seen) {
                        eprintln!("The site separation server ended a connection: {error:#}");
                    }
                });
            }
        });
        Ok(server)
    }

    /// The requests for `path` since the last call.
    fn take(&self, path: &str) -> Vec<Seen> {
        let mut seen = self.seen.lock().unwrap();
        let (found, rest) = seen.drain(..).partition(|request| request.path == path);
        *seen = rest;
        found
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.address);
    }
}

fn serve(stream: TcpStream, seen: &Mutex<Vec<Seen>>) -> Result<()> {
    let connection = stream.peer_addr()?;
    let port = stream.local_addr()?.port();
    let mut reader = BufReader::new(stream);
    // The browser tries HTTPS first. That is not a request.
    while reader
        .fill_buf()?
        .first()
        .is_some_and(u8::is_ascii_uppercase)
    {
        let mut request = String::new();
        reader.read_line(&mut request)?;
        let mut cookies = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("cookie")
            {
                cookies = value.trim().to_owned();
            }
        }
        let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
        let third_party = format!("http://localhost:{port}");
        let (kind, headers, body) = match path.as_str() {
            "/visit" => (
                "text/html",
                "Cache-Control: no-store\r\nSet-Cookie: visitor=1; Max-Age=3600; SameSite=None; Secure\r\n",
                "<!doctype html><title>Third party</title>".to_owned(),
            ),
            "/live.js" => (
                "text/javascript",
                "Cache-Control: no-store\r\nSet-Cookie: here=1; Max-Age=3600; SameSite=None; Secure; Partitioned\r\n",
                "window.live = true;".to_owned(),
            ),
            "/kept.js" => (
                "text/javascript",
                "Cache-Control: max-age=3600\r\n",
                "window.kept = true;".to_owned(),
            ),
            _ => (
                "text/html",
                "Cache-Control: no-store\r\n",
                format!(
                    "<!doctype html><title>Site</title><script src=\"{third_party}/live.js\"></script><script src=\"{third_party}/kept.js\"></script>"
                ),
            ),
        };
        seen.lock().unwrap().push(Seen {
            path,
            connection,
            cookies,
        });
        write!(
            reader.get_mut(),
            "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )?;
    }
    Ok(())
}

pub(super) fn check(driver: &Driver, app: &Path, profile: &Path, downloads: &Path) -> Result<()> {
    let server = Server::start()?;
    let port = server.address.port();
    let third_party = format!("http://localhost:{port}/visit");
    let site = format!("http://127.0.0.1:{port}/site");
    let other_site = format!("http://{BLOCKER_TEST_HOST}:{port}/site");

    let session = driver.start_session(app, profile, downloads, BrowserMode::Standard)?;
    let open = |url: &str| driver.post(&session, "/url", json!({"url": url}));
    let live = |url: &str| -> Result<Seen> {
        open(url)?;
        let loaded = driver.post(
            &session,
            "/execute/sync",
            json!({"script": "return window.live && window.kept;", "args": []}),
        )?;
        ensure!(loaded == true, "{url} did not load its third party");
        let requests = server.take("/live.js");
        requests
            .last()
            .cloned()
            .with_context(|| format!("{url} did not ask its third party"))
    };

    open(&third_party)?;
    open(&third_party)?;
    let visits = server.take("/visit");
    ensure!(
        visits
            .last()
            .is_some_and(|visit| visit.cookies.contains("visitor=1")),
        "A website did not get its own cookie: {visits:?}"
    );

    let first = live(&site)?;
    ensure!(
        first.cookies.is_empty(),
        "An embedded third party got the cookie of its own website: {first:?}"
    );
    let kept = server.take("/kept.js");
    ensure!(
        kept.len() == 1,
        "The first site did not load the script to keep"
    );
    // The page loads both scripts at once.
    let connections = [first.connection, kept[0].connection];

    let again = live(&site)?;
    ensure!(
        again.cookies == "here=1",
        "A third party did not get its cookie for this site: {again:?}"
    );
    ensure!(
        server.take("/kept.js").is_empty(),
        "The cache did not work within a site"
    );
    ensure!(
        connections.contains(&again.connection),
        "A connection was not used again within a site"
    );

    let other = live(&other_site)?;
    ensure!(
        other.cookies.is_empty(),
        "A third party got the cookie of another site: {other:?}"
    );
    ensure!(
        server.take("/kept.js").len() == 1,
        "Two sites share the cache of their third party"
    );
    ensure!(
        !connections.contains(&other.connection),
        "Two sites share the connection to their third party"
    );
    session.close()?;
    check_network_log(profile)
}
