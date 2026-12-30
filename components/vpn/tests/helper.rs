//! Runs the program that the browser starts, in its sandbox.
#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod server;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use server::{CLIENT_KEY, SHARED_KEY, Server};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const PASSWORD: &str = "synthetic-password-of-this-start-only";

struct Helper {
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<String>,
    /// All that it said.
    said: Vec<String>,
}

impl Helper {
    fn start(request: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_stainless-vpn"))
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
            said: Vec::new(),
        }
    }

    fn next(&mut self) -> Value {
        let line = self.lines.recv_timeout(Duration::from_secs(10)).unwrap();
        self.said.push(line.clone());
        serde_json::from_str(&line).unwrap()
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
        self.said.extend(self.lines.try_iter());
        (status.code().unwrap(), errors)
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn in_sandbox(process: &Child) -> bool {
    unsafe extern "C" {
        fn sandbox_check(process: i32, operation: *const std::ffi::c_char, filter: i32) -> i32;
    }
    // SAFETY: without an operation it only says whether the process has a sandbox.
    unsafe { sandbox_check(process.id().cast_signed(), std::ptr::null(), 0) == 1 }
}

fn request(config: &str, password: Option<&str>) -> String {
    format!("{}\n", json!({"config": config, "password": password}))
}

fn get(port: u16, url: &str) -> String {
    let mut proxy = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let password = STANDARD.encode(format!("stainless:{PASSWORD}"));
    write!(
        proxy,
        "GET {url} HTTP/1.1\r\nProxy-Authorization: Basic {password}\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    proxy.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn connects_and_ends_with_its_input() {
    let server = Server::start();
    // A name, so that the lookup runs in the sandbox too.
    let config = server.config().replace("127.0.0.1:", "localhost:");
    let mut helper = Helper::start(&request(&config, Some(PASSWORD)));
    let about = helper.next();
    assert_eq!(
        about,
        json!({
            "event": "config",
            "server": format!("localhost:{}", server.address.port()),
            "ipv6": false,
            "skipped_commands": false,
        })
    );
    assert!(in_sandbox(&helper.child));
    let listening = helper.next();
    assert_eq!(listening["event"], "listening");
    let port = u16::try_from(listening["port"].as_u64().unwrap()).unwrap();
    assert_eq!(
        helper.next(),
        json!({"event": "state", "state": "connecting"})
    );
    assert_eq!(helper.next(), json!({"event": "state", "state": "on"}));
    assert!(get(port, "http://site.example/").ends_with("hello"));

    drop(helper.input.take());
    let (code, errors) = helper.wait();
    assert_eq!((code, errors.as_str()), (0, ""));
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());

    let public = server.config();
    let public = public.lines().find(|line| line.starts_with("PublicKey"));
    let said = helper.said.join("\n");
    for secret in [
        &STANDARD.encode(CLIENT_KEY),
        &STANDARD.encode(SHARED_KEY),
        public.unwrap().trim_start_matches("PublicKey = "),
        PASSWORD,
    ] {
        assert!(!said.contains(secret), "{said}");
    }
}

#[test]
fn checks_a_file_without_connecting() {
    let server = Server::start();
    let config = server.config().replace("DNS", "PostUp = true\nDNS");
    let mut helper = Helper::start(&request(&config, None));
    assert_eq!(helper.next()["skipped_commands"], true);
    assert_eq!(helper.wait().0, 0);
    assert_eq!(helper.said.len(), 1);
    assert!(server.seen.lock().unwrap().is_empty());
}

#[test]
fn says_why_a_file_is_refused_without_quoting_it() {
    let secret = "c2VjcmV0LXN5bnRoZXRpYw==";
    let config = format!("[Interface]\nPrivateKey = {secret}\n");
    let mut helper = Helper::start(&request(&config, Some(PASSWORD)));
    assert_eq!(
        helper.next(),
        json!({"event": "refused", "reason": "Line 2 has a value that cannot be read"})
    );
    let (code, errors) = helper.wait();
    assert_eq!((code, errors.as_str()), (0, ""));

    for broken in [
        format!("{{\"config\": 1, \"other\": \"{secret}\"}}\n"),
        format!("{secret}\n"),
        request("", Some(secret)).trim_end().to_owned(),
        request(&Server::start().config(), Some("short")),
    ] {
        let mut helper = Helper::start(&broken);
        drop(helper.input.take());
        let (code, errors) = helper.wait();
        assert_eq!(code, 1);
        assert!(!errors.is_empty() && !errors.contains(secret), "{errors}");
        assert!(!helper.said.join("").contains(secret));
    }
}

/// The sandbox is for a whole process and for good, so this test runs itself in another one.
#[test]
fn the_sandbox_leaves_only_what_the_vpn_needs() {
    const INSIDE: &str = "STAINLESS_VPN_TEST_SANDBOX";
    if std::env::var_os(INSIDE).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_sandbox_leaves_only_what_the_vpn_needs"])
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
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let file = std::env::current_exe().unwrap();
    let folder = tempfile::tempdir().unwrap();
    // All of it works before.
    TcpStream::connect(address).unwrap();
    std::fs::File::open(&file).unwrap();
    std::fs::write(folder.path().join("before"), "").unwrap();
    Command::new("/usr/bin/true").status().unwrap();

    stainless_vpn::sandbox::enter().unwrap();
    let denied = |result: std::io::Result<()>, what: &str| {
        let kind = result.expect_err(what).kind();
        assert_eq!(kind, std::io::ErrorKind::PermissionDenied, "{what}");
    };
    denied(
        TcpStream::connect(address).map(drop),
        "TCP to this computer",
    );
    let site = "203.0.113.10:443".parse().unwrap();
    let connect = TcpStream::connect_timeout(&site, Duration::from_secs(1));
    denied(connect.map(drop), "TCP to a site");
    denied(std::fs::File::open(&file).map(drop), "reading a file");
    denied(std::fs::read_dir("/Users").map(drop), "listing a folder");
    denied(
        std::fs::write(folder.path().join("after"), ""),
        "writing a file",
    );
    denied(
        Command::new("/usr/bin/true").status().map(drop),
        "a program",
    );
    // The system looks up names there.
    UnixStream::connect("/private/var/run/mDNSResponder").unwrap();
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.send_to(b"x", other.local_addr().unwrap()).unwrap();
}
