//! Stands in for the Tor program in tests: takes the same options and follows the control protocol
//! as far as the helper uses it. The connections go to the server that the test runs, whose address is
//! in the folder for data. It also writes there what its sandbox lets it do, and its bridges. Under the
//! name of the program that hides what Tor sends, it stands in for that one.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Result, Write, copy, stdin};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::thread::spawn;

const COOKIE: [u8; 32] = [0x5a; 32];

fn main() -> Result<()> {
    if std::env::args().next().unwrap().ends_with("/lyrebird") {
        if std::env::var("TOR_PT_CLIENT_TRANSPORTS").is_ok_and(|kinds| kinds == "meek_lite") {
            return hide_request();
        }
        let folder = std::env::var("TOR_PT_STATE_LOCATION").unwrap();
        return fs::write(folder + "/transport", allowed().join("\n"));
    }
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let position = |name: &str| arguments.iter().position(|argument| argument == name);
    let value = |name: &str| arguments[position(name).unwrap() + 1].as_str();
    assert_eq!(value("--defaults-torrc"), "/dev/null");
    let mut bridges = String::new();
    if value("-f") == "-" {
        stdin().read_to_string(&mut bridges)?;
    } else {
        assert_eq!(value("-f"), "/dev/null");
    }
    let start = position("--ignore-missing-torrc").unwrap() + 1;
    let options: HashMap<_, _> = arguments[start..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[name, value]| (name.as_str(), value.as_str()))
        .collect();
    let socket = |name: &str| options[name].strip_prefix("unix:").unwrap().to_owned();
    let data = Path::new(options["DataDirectory"]);
    assert_eq!(options["CookieAuthentication"], "1");

    if data.join("fail").exists() {
        eprintln!("[warn] synthetic failure");
        std::process::exit(3);
    }
    fs::write(data.join("allowed"), allowed().join("\n"))?;
    fs::write(data.join("bridges"), &bridges)?;
    if let Some((_, program)) = bridges.trim_end().split_once(" exec ") {
        let status = Command::new(program)
            .env("TOR_PT_STATE_LOCATION", data)
            .status()?;
        assert!(status.success());
    }
    fs::write(options["CookieAuthFile"], COOKIE)?;
    let server = fs::read_to_string(data.join("server"))?;
    let socks = UnixListener::bind(socket("SocksPort"))?;
    spawn(move || {
        for client in socks.incoming().map_while(Result::ok) {
            let server = server.clone();
            spawn(move || pass_on(&client, &server));
        }
    });
    let control = UnixListener::bind(socket("ControlPort"))?;
    // Ends with the connection, as Tor does for its owner. It can break in the middle of an answer.
    let followed = follow(control.accept()?.0, data);
    fs::write(data.join("ended"), "")?;
    followed
}

/// Passes connections on to the server of the test, whose address is next to this program, and tells it
/// first what the sandbox allows.
fn hide_request() -> Result<()> {
    let program = std::env::current_exe()?;
    let server = fs::read_to_string(program.with_file_name("service"))?;
    let (report, server) = server.split_once(' ').unwrap();
    let state = std::env::var("TOR_PT_STATE_LOCATION").unwrap();
    assert!(fs::write(state + "/file", "").is_ok());
    TcpStream::connect(report)?.write_all(allowed().join("\n").as_bytes())?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    println!(
        "VERSION 1\nCMETHOD meek_lite socks5 {}\nCMETHODS DONE",
        listener.local_addr()?
    );
    let server = server.to_owned();
    spawn(move || {
        for client in listener.incoming().map_while(Result::ok) {
            let server = TcpStream::connect(&server).unwrap();
            let (mut from, mut to) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            spawn(move || copy(&mut from, &mut to));
            spawn(move || copy(&mut &server, &mut &client));
        }
    });
    // As the real one does.
    stdin().read_to_end(&mut Vec::new())?;
    println!("STATUS TYPE=end");
    Ok(())
}

fn follow(mut control: UnixStream, data: &Path) -> Result<()> {
    let password: String = COOKIE.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut owned = false;
    let mut known = false;
    for line in BufReader::new(control.try_clone()?).lines() {
        let line = line?;
        if line == format!("AUTHENTICATE {password}") {
            known = true;
        }
        assert!(known, "a command before the password");
        let answer = match line.as_str() {
            "GETINFO status/bootstrap-phase" => {
                assert!(owned);
                "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=10 TAG=conn_done\r\n250 OK\r\n\
                 650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n"
                    .to_owned()
            }
            "GETINFO status/version/current" => {
                let version = fs::read_to_string(data.join("version"))?;
                format!("250-status/version/current={version}\r\n250 OK\r\n")
            }
            "TAKEOWNERSHIP" => {
                owned = true;
                "250 OK\r\n".to_owned()
            }
            _ => "250 OK\r\n".to_owned(),
        };
        control.write_all(answer.as_bytes())?;
        if data.join("stop").exists() {
            break;
        }
    }
    Ok(())
}

fn pass_on(client: &UnixStream, server: &str) -> Result<()> {
    let server = TcpStream::connect(server)?;
    let (mut from, mut to) = (client.try_clone()?, server.try_clone()?);
    spawn(move || {
        let _ = copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    copy(&mut &server, &mut &*client)?;
    client.shutdown(Shutdown::Write)
}

fn allowed() -> Vec<&'static str> {
    let outside = std::env::temp_dir().join("stainless-tor-outside");
    [
        ("read a file", fs::read("/private/etc/hosts").is_ok()),
        ("list a folder", fs::read_dir("/Users").is_ok()),
        ("write a file", fs::write(outside, "").is_ok()),
        ("listen", TcpListener::bind("127.0.0.1:0").is_ok()),
        (
            "look up a name",
            UnixStream::connect("/private/var/run/mDNSResponder").is_ok(),
        ),
        (
            "UDP",
            UdpSocket::bind("127.0.0.1:0")
                .is_ok_and(|udp| udp.send_to(b"x", "127.0.0.1:9").is_ok()),
        ),
        (
            "start a program",
            Command::new("/usr/bin/true").status().is_ok(),
        ),
        (
            "environment",
            std::env::vars_os().any(|(name, _)| name == "HOME"),
        ),
    ]
    .into_iter()
    .filter_map(|(what, works)| works.then_some(what))
    .collect()
}
