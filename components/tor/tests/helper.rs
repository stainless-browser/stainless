//! Runs the program that the browser starts, in its sandbox, with a stand-in for Tor.
#![cfg(target_os = "macos")]

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use stainless_tor::Address;
use stainless_tor_test_server::{Asked, Kind, Server};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PASSWORD: &str = "synthetic-password-of-this-start-only";

struct Helper {
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<String>,
    port: u16,
}

impl Helper {
    fn launch(request: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_stainless-tor"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(request.as_bytes()).unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            output
                .lines()
                .map_while(Result::ok)
                .all(|line| sender.send(line).is_ok())
        });
        Self {
            child,
            input: Some(input),
            lines,
            port: 0,
        }
    }

    fn start(tor: SocketAddr) -> Self {
        Self::listening(&request(&tor.to_string(), PASSWORD))
    }

    fn listening(request: &str) -> Self {
        let mut helper = Self::launch(request);
        let listening = helper.next();
        assert_eq!(listening["event"], "listening");
        helper.port = u16::try_from(listening["port"].as_u64().unwrap()).unwrap();
        assert_eq!(helper.state(), "checking");
        helper
    }

    fn next(&self) -> Value {
        let line = self.lines.recv_timeout(Duration::from_secs(15)).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn state(&self) -> String {
        let event = self.next();
        assert_eq!(event["event"], "state");
        event["state"].as_str().unwrap().to_owned()
    }

    fn wait(&mut self) -> (i32, String) {
        let started = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "still running");
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut errors = String::new();
        let mut stderr = self.child.stderr.take().unwrap();
        stderr.read_to_string(&mut errors).unwrap();
        (status.code().unwrap(), errors)
    }

    fn send(&self, request: &str) -> String {
        let password = STANDARD.encode(format!("stainless:{PASSWORD}"));
        let request = request.replace("AUTH", &format!("Proxy-Authorization: Basic {password}"));
        let mut proxy = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        proxy.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        proxy.read_to_string(&mut answer).unwrap();
        answer
    }

    fn get(&self, url: &str, label: &str) -> String {
        let label = if label.is_empty() {
            String::new()
        } else {
            format!("Stainless-Circuit: {label}\r\n")
        };
        self.send(&format!("GET {url} HTTP/1.1\r\nAUTH\r\n{label}\r\n"))
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn request(socks: &str, password: &str) -> String {
    format!("{}\n", json!({"socks": socks, "password": password}))
}

/// A folder for the stand-in of the Tor program, which connects to `server`.
fn data(server: SocketAddr, version: &str) -> tempfile::TempDir {
    let data = tempfile::tempdir().unwrap();
    std::fs::write(data.path().join("server"), server.to_string()).unwrap();
    std::fs::write(data.path().join("version"), version).unwrap();
    data
}

fn program() -> PathBuf {
    let folder = Path::new(env!("CARGO_BIN_EXE_stainless-tor")).parent();
    folder.unwrap().join("examples/synthetic_tor")
}

fn own_request(data: &Path) -> String {
    let tor = json!({"program": program(), "data": data});
    format!("{}\n", json!({"tor": tor, "password": PASSWORD}))
}

fn wait_for(file: &Path) {
    let started = Instant::now();
    while !file.exists() {
        assert!(started.elapsed() < Duration::from_secs(5), "{file:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Answers each connection once and remembers what it got.
fn site() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let mut client = client.unwrap();
            let mut buffer = vec![0; 4096];
            let read = client.read(&mut buffer).unwrap();
            let text = String::from_utf8_lossy(&buffer[..read]).into_owned();
            seen.lock().unwrap().push(text);
            client
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .unwrap();
        }
    });
    (address, requests)
}

fn passwords(asked: &[Asked]) -> Vec<String> {
    asked
        .iter()
        .map(|asked| {
            let (user, password) = asked.login.clone().unwrap();
            assert_eq!(user, "<torS0X>0");
            password
        })
        .collect()
}

#[test]
fn pages_go_through_tor_and_sites_stay_apart() {
    let (address, requests) = site();
    let sites = [
        ("site.example:80", address),
        ("synthetic.onion:443", address),
    ];
    let tor = Server::start(Kind::Tor, &sites).unwrap();
    let helper = Helper::start(tor.address);
    assert_eq!(helper.state(), "on");

    assert!(
        helper
            .get("http://site.example/a?b=c", "one")
            .ends_with("hello")
    );
    helper.get("http://site.example/", "one");
    helper.get("http://site.example/", "two");
    helper.get("http://site.example/", "");
    helper.get("http://site.example/", "");
    let through = helper.send(
        "CONNECT synthetic.onion:443 HTTP/1.1\r\nAUTH\r\nStainless-Circuit: one\r\n\r\nbytes",
    );
    assert!(through.starts_with("HTTP/1.1 200 Connection established\r\n\r\n"));
    assert!(through.ends_with("hello"));

    let asked = tor.asked();
    let to: Vec<_> = asked.iter().map(|asked| asked.to.as_str()).collect();
    assert_eq!(&to[..5], ["site.example:80"; 5]);
    assert_eq!(to[5], "synthetic.onion:443");
    let used = passwords(&asked);
    assert_eq!(used[0], used[1]);
    assert_eq!(used[0], used[5]);
    assert!(used[0].ends_with("-one"));
    // Two labels and two requests without one.
    assert_eq!(used.iter().collect::<HashSet<_>>().len(), 4);
    // No site learns the label or the password.
    assert_eq!(
        requests.lock().unwrap()[0],
        "GET /a?b=c HTTP/1.1\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(requests.lock().unwrap()[5], "bytes");

    // The same label after a new start is not the same circuit.
    let other = Helper::start(tor.address);
    assert_eq!(other.state(), "on");
    other.get("http://site.example/", "one");
    assert_ne!(passwords(&tor.asked())[6], used[0]);
}

#[test]
fn refuses_what_is_nearby_or_not_asked_properly() {
    let (address, requests) = site();
    let tor = Server::start(Kind::Tor, &[]).unwrap();
    let helper = Helper::start(tor.address);
    assert_eq!(helper.state(), "on");
    for url in [
        format!("http://{address}/"),
        format!("http://localhost:{}/", address.port()),
        "http://printer/".to_owned(),
    ] {
        let answer = helper.get(&url, "one");
        assert!(answer.starts_with("HTTP/1.1 502"), "{url}: {answer}");
        assert!(answer.ends_with("your own network."), "{url}: {answer}");
    }
    for label in [
        "a b",
        "a,b",
        "\u{e4}",
        &"a".repeat(129),
        "a\r\nStainless-Circuit: b",
    ] {
        let answer = helper.get("http://site.example/", label);
        assert!(answer.starts_with("HTTP/1.1 400"), "{label}: {answer}");
    }
    let stranger = helper.send("CONNECT site.example:443 HTTP/1.1\r\n\r\n");
    assert!(stranger.starts_with("HTTP/1.1 407"), "{stranger}");
    assert!(tor.asked().is_empty());
    assert!(requests.lock().unwrap().is_empty());

    let answer = helper.get("http://unknown.example/", "one");
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert_eq!(tor.asked().len(), 1);
}

#[test]
fn without_tor_nothing_loads_until_it_is_back() {
    let (address, requests) = site();
    let sites = [("site.example:80", address)];
    let tor = Server::start(Kind::Tor, &sites).unwrap();
    let helper = Helper::start(tor.address);
    assert_eq!(helper.state(), "on");
    tor.stop().unwrap();
    let stopped = Instant::now();
    let answer = helper.get("http://site.example/", "one");
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert!(answer.ends_with("Tor does not run."), "{answer}");
    assert_eq!(helper.state(), "no_answer");
    // A failed page is enough to notice it, without the next regular check.
    assert!(stopped.elapsed() < Duration::from_secs(3));
    assert!(requests.lock().unwrap().is_empty());

    let tor = Server::start_at(&tor.address.to_string(), Kind::Tor, &sites).unwrap();
    assert_eq!(helper.state(), "on");
    assert!(helper.get("http://site.example/", "one").ends_with("hello"));
    assert_eq!(tor.asked().len(), 1);
    // More than one regular check later. Tor writes a warning for each of these.
    std::thread::sleep(Duration::from_secs(11));
    assert_eq!(tor.checks(), 1);
}

#[test]
fn uses_nothing_that_is_not_tor() {
    let (address, requests) = site();
    for (kind, state) in [
        (Kind::OtherSocks, "not_tor"),
        (Kind::WithoutPasswords, "not_tor"),
        (Kind::Silent, "no_answer"),
    ] {
        let other = Server::start(kind, &[("site.example:80", address)]).unwrap();
        let helper = Helper::start(other.address);
        assert_eq!(helper.state(), state, "{kind:?}");
        let answer = helper.get("http://site.example/", "one");
        assert!(answer.starts_with("HTTP/1.1 503"), "{kind:?}: {answer}");
        assert!(other.asked().is_empty(), "{kind:?}");
    }
    assert!(requests.lock().unwrap().is_empty());
}

#[test]
fn starts_a_tor_of_its_own_in_a_sandbox() {
    let (address, _) = site();
    let server = Server::start(Kind::Tor, &[("site.example:80", address)]).unwrap();
    let data = data(server.address, "obsolete");
    let mut helper = Helper::listening(&own_request(data.path()));
    let mut events: Vec<_> = (0..4).map(|_| helper.next()).collect();
    // The check for Tor and what Tor reports come independently.
    events.sort_by_key(|event| event["event"] == "state");
    assert_eq!(
        events,
        [
            json!({"event": "network", "percent": 10}),
            json!({"event": "network", "percent": 100}),
            json!({"event": "unsafe_version"}),
            json!({"event": "state", "state": "on"}),
        ]
    );
    assert!(helper.get("http://site.example/", "one").ends_with("hello"));
    assert!(passwords(&server.asked())[0].ends_with("-one"));
    let allowed = std::fs::read_to_string(data.path().join("allowed")).unwrap();
    assert_eq!(allowed, "");

    drop(helper.input.take());
    assert_eq!(helper.wait(), (0, String::new()));
    wait_for(&data.path().join("ended"));
}

#[test]
fn bridges_get_only_what_they_need() {
    const PRINT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    let server = Server::start(Kind::Tor, &[]).unwrap();
    let app = tempfile::tempdir().unwrap();
    for name in ["tor", "lyrebird"] {
        std::fs::copy(program(), app.path().join(name)).unwrap();
    }
    for (bridge, allowed) in [
        (format!("192.0.2.1:443 {PRINT}"), None),
        (
            format!("obfs4 192.0.2.1:443 {PRINT} cert=a"),
            Some("listen"),
        ),
        (
            format!("webtunnel 192.0.2.1:443 {PRINT} url=https://site.example/"),
            Some("listen\nlook up a name"),
        ),
        (
            format!("snowflake 192.0.2.1:443 {PRINT} ice=stun:site.example:3478"),
            Some("listen\nlook up a name\nUDP"),
        ),
    ] {
        let data = data(server.address, "recommended");
        let request = json!({
            "password": PASSWORD,
            "tor": {
                "program": app.path().join("tor"),
                "data": data.path(),
                "bridges": {"given": [bridge]},
            },
        });
        let mut helper = Helper::listening(&format!("{request}\n"));
        let read = |name: &str| std::fs::read_to_string(data.path().join(name));
        let arguments = Command::new("/bin/ps")
            .args(["-axww", "-o", "args="])
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&arguments.stdout).contains(&bridge));
        assert!(
            read("bridges")
                .unwrap()
                .starts_with(&format!("UseBridges 1\nBridge {bridge}\n"))
        );
        // It has the same sandbox as the program that Tor starts, which can start no other.
        assert_eq!(read("transport").ok().as_deref(), allowed, "{bridge}");
        assert_eq!(read("allowed").unwrap(), allowed.unwrap_or_default());
        drop(helper.input.take());
        assert_eq!(helper.wait(), (0, String::new()));
    }
}

#[test]
fn asks_for_bridges_only_through_what_hides_it() {
    let (address, requests) = site();
    let server =
        Server::start(Kind::OtherSocks, &[("bridges.torproject.org:443", address)]).unwrap();
    let report = TcpListener::bind("127.0.0.1:0").unwrap();
    let app = tempfile::tempdir().unwrap();
    let transport = app.path().join("lyrebird");
    std::fs::copy(program(), &transport).unwrap();
    let service = format!("{} {}", report.local_addr().unwrap(), server.address);
    std::fs::write(app.path().join("service"), service).unwrap();

    let request = json!({"ask": {"program": transport, "country": "xx"}});
    let mut helper = Helper::launch(&format!("{request}\n"));
    let mut allowed = String::new();
    let mut client = report.accept().unwrap().0;
    client.read_to_string(&mut allowed).unwrap();
    assert_eq!(allowed, "listen\nlook up a name");
    // The site here is no safe one, so it learns nothing.
    let (code, error) = helper.wait();
    assert_eq!(code, 1);
    assert!(error.contains("no safe connection"), "{error}");
    let asked = server.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].to, "bridges.torproject.org:443");
    let (user, password) = asked[0].login.clone().unwrap();
    assert!(user.starts_with("targets=https://"), "{user}");
    assert_eq!(password, "\0");
    assert!(!requests.lock().unwrap()[0].contains("transports"));

    for wrong in [
        json!({"program": transport, "country": "XX"}),
        json!({"program": "/usr/bin/true"}),
        json!({"program": "lyrebird"}),
    ] {
        let mut helper = Helper::launch(&format!("{}\n", json!({"ask": wrong})));
        assert_eq!(helper.wait().0, 1, "{wrong}");
    }
}

#[test]
fn tor_ends_when_the_helper_is_killed() {
    let server = Server::start(Kind::Tor, &[]).unwrap();
    let data = data(server.address, "recommended");
    let mut helper = Helper::listening(&own_request(data.path()));
    helper.child.kill().unwrap();
    wait_for(&data.path().join("ended"));
}

#[test]
fn ends_when_its_tor_does() {
    let server = Server::start(Kind::Tor, &[]).unwrap();
    let data = data(server.address, "recommended");
    std::fs::write(data.path().join("stop"), "").unwrap();
    let mut helper = Helper::launch(&own_request(data.path()));
    let (code, errors) = helper.wait();
    assert_eq!(code, 1);
    assert!(errors.contains("Tor has ended"), "{errors}");

    std::fs::remove_file(data.path().join("stop")).unwrap();
    std::fs::write(data.path().join("fail"), "").unwrap();
    let (code, errors) = Helper::launch(&own_request(data.path())).wait();
    assert_eq!(code, 1);
    assert!(errors.contains("synthetic failure"), "{errors}");
    assert!(errors.contains("right after its start"), "{errors}");
}

#[test]
fn ends_with_its_input() {
    let tor = Server::start(Kind::Tor, &[]).unwrap();
    let mut helper = Helper::start(tor.address);
    drop(helper.input.take());
    assert_eq!(helper.wait(), (0, String::new()));
    assert!(TcpStream::connect(("127.0.0.1", helper.port)).is_err());
}

#[test]
fn refuses_requests_that_are_not_valid_without_quoting_them() {
    let secret = "synthetic-secret-that-nobody-may-quote";
    for broken in [
        format!("{secret}\n"),
        request("127.0.0.1:9050", PASSWORD).trim_end().to_owned(),
        request("127.0.0.1:9050", "short"),
        request("127.0.0.1:0", secret),
        // Not encrypted on the way there.
        request("192.0.2.1:9050", secret),
        request(&format!("{secret}:9050"), secret),
        format!("{}\n", json!({"password": secret})),
        format!(
            "{}\n",
            json!({"password": secret, "tor": {"program": "tor", "data": "/"}})
        ),
        format!(
            "{}\n",
            json!({"password": PASSWORD, "tor": {"program": program(), "data": "/tmp", "bridges": {"given": [secret]}}})
        ),
        format!(
            "{}\n",
            json!({"password": secret, "socks": "127.0.0.1:9050", "tor": {"program": "/x", "data": "/"}})
        ),
    ] {
        let mut helper = Helper::launch(&broken);
        drop(helper.input.take());
        let (code, errors) = helper.wait();
        assert_eq!(code, 1, "{broken}");
        assert!(!errors.is_empty() && !errors.contains(secret), "{errors}");
        assert!(helper.lines.recv().is_err());
    }
}

/// The sandbox is for a whole process and for good, so this test runs itself in another one.
#[test]
fn the_sandbox_leaves_only_the_way_to_tor() {
    const INSIDE: &str = "STAINLESS_TOR_TEST_SANDBOX";
    if std::env::var_os(INSIDE).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_sandbox_leaves_only_the_way_to_tor"])
            .env(INSIDE, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let tor = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = other.local_addr().unwrap();
    let file = std::env::current_exe().unwrap();
    let datagrams = UdpSocket::bind("127.0.0.1:0").unwrap();
    // All of it works before.
    std::fs::File::open(&file).unwrap();
    datagrams.send_to(b"x", "127.0.0.1:9").unwrap();
    UnixStream::connect("/private/var/run/mDNSResponder").unwrap();
    Command::new("/usr/bin/true").status().unwrap();

    stainless_tor::sandbox::enter(&Address::Port(tor.local_addr().unwrap())).unwrap();
    TcpStream::connect(tor.local_addr().unwrap()).unwrap();
    let denied = |result: std::io::Result<()>, what: &str| {
        let kind = result.expect_err(what).kind();
        assert_eq!(kind, std::io::ErrorKind::PermissionDenied, "{what}");
    };
    denied(
        TcpStream::connect(other).map(drop),
        "TCP to another program on this computer",
    );
    let site = "203.0.113.10:443".parse().unwrap();
    let connect = TcpStream::connect_timeout(&site, Duration::from_secs(1));
    denied(connect.map(drop), "TCP to a site");
    let sent = datagrams.send_to(b"x", "127.0.0.1:9");
    denied(sent.map(drop), "UDP");
    denied(
        UnixStream::connect("/private/var/run/mDNSResponder").map(drop),
        "looking up a name",
    );
    denied(std::fs::File::open(&file).map(drop), "reading a file");
    denied(
        std::fs::write(std::env::temp_dir().join("stainless-tor-after"), ""),
        "writing a file",
    );
    denied(
        Command::new("/usr/bin/true").status().map(drop),
        "a program",
    );
}
