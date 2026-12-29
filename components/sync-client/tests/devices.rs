//! Devices against the real server on localhost. All texts are synthetic.

use stainless_sync::{JoinRequest, Kind, RecoveryKey, SecretKeys};
use stainless_sync_client::{Device, Folder, Server};
use stainless_sync_server::{Limits, Settings, Store, serve, unix_seconds};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Fixture {
    url: String,
    folder: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let store = Store::open(&folder.path().join("sync.db")).unwrap();
        let settings = Settings {
            url: url.clone(),
            limits: Limits::default(),
        };
        std::thread::spawn(move || serve(store, settings, listener, None).unwrap());
        Self { url, folder }
    }

    fn invitation(&self) -> String {
        let mut store = Store::open(&self.folder.path().join("sync.db")).unwrap();
        store.invite(unix_seconds()).unwrap()
    }

    fn server(&self) -> Server {
        Server::new(&self.url, None).unwrap()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    fn folder(&self, name: &str) -> Folder {
        Folder::open(&self.path(name)).unwrap()
    }

    fn create(&self, name: &str) -> (Device, RecoveryKey) {
        let mut text = None;
        let keep = |key: &RecoveryKey| {
            text = Some(key.to_text());
            Ok(())
        };
        let invitation = self.invitation();
        let device = Device::create(self.folder(name), self.server(), &invitation, keep).unwrap();
        let key = RecoveryKey::from_text(&text.unwrap()).unwrap();
        (device, key)
    }

    fn join(&self, paired: &mut Device, name: &str) -> Device {
        let code = paired.offer().unwrap();
        std::thread::scope(|scope| {
            let joined = scope
                .spawn(|| Device::join(self.folder(name), self.server(), &code, name).unwrap());
            let agree = |shown: &str| {
                assert_eq!(shown, name);
                Ok(true)
            };
            assert!(paired.add(&code, agree).unwrap());
            joined.join().unwrap()
        })
    }
}

fn texts(device: &mut Device, kind: Kind) -> Vec<String> {
    device.receive(0).unwrap();
    let mut texts: Vec<_> = device
        .items(kind)
        .iter()
        .map(|item| item.text.clone())
        .collect();
    texts.sort();
    texts
}

#[test]
fn devices_sync_through_changes_of_the_group() {
    let fixture = Fixture::new();
    let (mut first, _) = fixture.create("first");
    first.send(Kind::Bookmarks, "one").unwrap();
    let mut second = fixture.join(&mut first, "second");
    second.send(Kind::Bookmarks, "two").unwrap();
    first.send(Kind::Settings, "setting").unwrap();
    first.send(Kind::Bookmarks, "three").unwrap();
    second.send_snapshot(Kind::Bookmarks).unwrap();
    let mut third = fixture.join(&mut second, "third");
    for device in [&mut first, &mut second, &mut third] {
        assert_eq!(texts(device, Kind::Bookmarks), ["one", "three", "two"]);
        assert_eq!(texts(device, Kind::Settings), ["setting"]);
        assert_eq!(device.devices().len(), 3);
    }

    // The second one made the snapshot, so a new one takes its place.
    let id = second.id();
    first.remove(&id).unwrap();
    let error = second.receive(0).unwrap_err();
    assert_eq!(error.to_string(), "Another device removed this one");
    assert!(first.remove(&id).is_err());
    first.send(Kind::Bookmarks, "four").unwrap();
    let mut fourth = fixture.join(&mut third, "fourth");
    for device in [&mut first, &mut third, &mut fourth] {
        assert_eq!(
            texts(device, Kind::Bookmarks),
            ["four", "one", "three", "two"]
        );
    }

    // What a device remembers is enough to go on.
    drop(third);
    let mut third = Device::open(fixture.folder("third"), None).unwrap();
    third.send(Kind::Bookmarks, "five").unwrap();
    assert_eq!(texts(&mut fourth, Kind::Bookmarks).len(), 5);
}

#[test]
fn the_recovery_key_brings_everything_back() {
    let fixture = Fixture::new();
    let (mut first, recovery) = fixture.create("first");
    let mut second = fixture.join(&mut first, "second");
    first.send(Kind::Bookmarks, "one").unwrap();
    first.send_snapshot(Kind::Bookmarks).unwrap();
    second.send(Kind::Bookmarks, "two").unwrap();
    second.send(Kind::Settings, "setting").unwrap();

    let folder = fixture.folder("new");
    let mut new = Device::recover(folder, fixture.server(), &recovery).unwrap();
    assert_eq!(new.devices().len(), 1);
    assert!(first.receive(0).is_err());
    assert!(second.send(Kind::Bookmarks, "late").is_err());
    new.send(Kind::Bookmarks, "three").unwrap();
    let mut other = fixture.join(&mut new, "other");
    for device in [&mut new, &mut other] {
        assert_eq!(texts(device, Kind::Bookmarks), ["one", "three", "two"]);
        assert_eq!(texts(device, Kind::Settings), ["setting"]);
    }

    let wrong = RecoveryKey::generate().unwrap();
    let folder = fixture.folder("wrong");
    assert!(Device::recover(folder, fixture.server(), &wrong).is_err());
}

#[test]
fn a_refused_device_does_not_join() {
    let fixture = Fixture::new();
    let (mut first, _) = fixture.create("first");
    let code = first.offer().unwrap();
    let keys = SecretKeys::from_device_secret(&[1; 32]).unwrap();
    let request = JoinRequest::new(&keys, "unknown").unwrap();
    let request = code.seal_request(&request).unwrap();
    let server = fixture.server();
    server
        .put_message(&code.mailbox(), "request", request)
        .unwrap();
    assert!(!first.add(&code, |_| Ok(false)).unwrap());
    let answer = fixture.server().read_message(&code.mailbox(), "answer", 0);
    assert_eq!(answer.unwrap(), None);
    assert_eq!(first.devices().len(), 1);
    // The folder has a device already, and another program cannot use it at the same time.
    assert!(Folder::open(&fixture.path("first")).is_err());
    drop(first);
    let folder = fixture.folder("first");
    assert!(Device::join(folder, fixture.server(), &code, "again").is_err());
}

/// The program as people use it, with what they type.
#[test]
fn the_program_pairs_two_devices() {
    let fixture = Fixture::new();
    let program = |name: &str, arguments: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stainless-sync"));
        command
            .arg("--device")
            .arg(fixture.path(name))
            .args(arguments);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command
    };
    let run = |name: &str, arguments: &[&str]| {
        let output = program(name, arguments).output().unwrap();
        assert!(output.status.success(), "{arguments:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let invitation = fixture.invitation();
    let created = run(
        "a",
        &[
            "create",
            "--server",
            &fixture.url,
            "--invitation",
            &invitation,
        ],
    );
    assert!(created.starts_with("Recovery key: "));

    let mut add = program("a", &["add"]).spawn().unwrap();
    let mut line = String::new();
    let mut output = BufReader::new(add.stdout.take().unwrap());
    output.read_line(&mut line).unwrap();
    let code = line.rsplit(": ").next().unwrap();
    let mut join = program("b", &["join", "--server", &fixture.url, "--name", "B"]);
    let mut join = join.spawn().unwrap();
    join.stdin
        .take()
        .unwrap()
        .write_all(code.as_bytes())
        .unwrap();
    add.stdin.take().unwrap().write_all(b"y\n").unwrap();
    assert!(join.wait().unwrap().success());
    assert!(add.wait().unwrap().success());

    run("a", &["send", "bookmarks", "https://synthetic.example/"]);
    let received = run("b", &["receive", "bookmarks"]);
    assert_eq!(received, "https://synthetic.example/\n");
    assert_eq!(run("b", &["devices"]).lines().count(), 2);
}

#[test]
fn a_snapshot_alone_is_enough_and_comes_once() {
    let fixture = Fixture::new();
    let (mut first, recovery) = fixture.create("first");
    first.send(Kind::Bookmarks, "one").unwrap();
    first.send_snapshot(Kind::Bookmarks).unwrap();
    let mut second = fixture.join(&mut first, "second");
    assert_eq!(texts(&mut second, Kind::Bookmarks), ["one"]);
    // Nothing is new, so the server waits.
    let start = Instant::now();
    second.receive(1).unwrap();
    assert!(start.elapsed() >= Duration::from_secs(1));

    // Both ways to remove the author of the only snapshot.
    let id = first.id();
    second.remove(&id).unwrap();
    let mut third = fixture.join(&mut second, "third");
    assert_eq!(texts(&mut third, Kind::Bookmarks), ["one"]);
    let mut new = Device::recover(fixture.folder("new"), fixture.server(), &recovery).unwrap();
    assert_eq!(texts(&mut new, Kind::Bookmarks), ["one"]);
}
