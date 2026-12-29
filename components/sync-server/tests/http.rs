//! Devices with synthetic data against the real server on localhost.

use reqwest::blocking::{Client, Response};
use reqwest::{Method, StatusCode};
use stainless_sync::{
    Authorization, Change, Entry, Group, GroupKeys, JoinAnswer, JoinRequest, Kind, MAX_PAIRING,
    Opened, Page, PairingCode, Position, Progress, RecoveryKey, Request, Sealed, SecretKeys,
    decode_list, to_hex,
};
use stainless_sync_server::{Dashboard, Limits, Settings, Store, is_postgres, serve, unix_seconds};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::TcpListener;
use std::path::Path;
use std::time::{Duration, Instant};

const PASSWORD: &str = "a synthetic password";
const MARKER: &[u8] = b"https://synthetic.example/marker";

fn new_keys() -> SecretKeys {
    let mut secret = [0; 32];
    aws_lc_rs::rand::fill(&mut secret).unwrap();
    SecretKeys::from_device_secret(&secret).unwrap()
}

/// Set it to the address of an empty PostgreSQL to run the tests with it instead of SQLite.
const POSTGRES: &str = "STAINLESS_SYNC_TEST_POSTGRES";

fn postgres_client(address: &str) -> postgres::Client {
    postgres::Client::connect(address, postgres::NoTls).unwrap()
}

/// Each server has a database of its own. They stay until PostgreSQL is thrown away.
fn new_postgres_database() -> Option<String> {
    let address = std::env::var(POSTGRES).ok()?;
    let mut random = [0; 8];
    aws_lc_rs::rand::fill(&mut random).unwrap();
    let name = format!("sync_{}", to_hex(&random));
    postgres_client(&address)
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .unwrap();
    Some(format!("{address}/{name}"))
}

struct Server {
    url: String,
    dashboard: String,
    database: String,
    folder: tempfile::TempDir,
}

impl Server {
    /// Runs until the test process ends.
    fn start(limits: Limits) -> Self {
        match new_postgres_database() {
            Some(database) => Self::start_with(limits, tempfile::tempdir().unwrap(), database),
            None => Self::start_with_file(limits),
        }
    }

    fn start_with_file(limits: Limits) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let database = folder.path().join("sync.db").to_str().unwrap().into();
        Self::start_with(limits, folder, database)
    }

    fn start_with(limits: Limits, folder: tempfile::TempDir, database: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let mut store = Store::connect(&database).unwrap();
        store.lock_for_server().unwrap();
        let settings = Settings {
            url: url.clone(),
            limits,
        };
        let dashboard_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dashboard = format!("http://{}", dashboard_listener.local_addr().unwrap());
        let with_dashboard = Some((Dashboard::new(PASSWORD).unwrap(), dashboard_listener));
        std::thread::spawn(move || serve(store, settings, listener, with_dashboard).unwrap());
        Self {
            url,
            dashboard,
            database,
            folder,
        }
    }

    /// Asks the dashboard as a browser that shows it.
    fn dashboard(&self, method: Method, path: &str) -> Response {
        Client::new()
            .request(method, format!("{}{path}", self.dashboard))
            .basic_auth("admin", Some(PASSWORD))
            .header("Origin", &self.dashboard)
            .send()
            .unwrap()
    }

    fn page(&self) -> String {
        let answer = self.dashboard(Method::GET, "/");
        assert_eq!(answer.status(), StatusCode::OK);
        answer.text().unwrap()
    }

    fn click(&self, path: &str) -> String {
        let answer = self.dashboard(Method::POST, path);
        assert_eq!(answer.status(), StatusCode::OK, "{path}");
        answer.text().unwrap()
    }

    /// Everything that the database has, also what SQLite has not moved to the main file.
    fn stored(&self) -> Vec<u8> {
        if !is_postgres(&self.database) {
            return std::fs::read_dir(self.folder.path())
                .unwrap()
                .flat_map(|file| std::fs::read(file.unwrap().path()).unwrap())
                .collect();
        }
        let mut stored = Vec::new();
        let mut client = postgres_client(&self.database);
        let tables = "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public'";
        for table in client.query(tables, &[]).unwrap() {
            let copy = format!("COPY {} TO STDOUT (FORMAT binary)", table.get::<_, &str>(0));
            let mut rows = client.copy_out(&copy).unwrap();
            rows.read_to_end(&mut stored).unwrap();
        }
        stored
    }

    fn invite(&self, now: u64) -> String {
        Store::connect(&self.database).unwrap().invite(now).unwrap()
    }

    fn create(&self, invitation: &str, entry: &Entry) -> StatusCode {
        Client::new()
            .post(format!("{}/v1/group", self.url))
            .header(
                "Authorization",
                format!("Stainless-Invitation {invitation}"),
            )
            .body(entry.to_bytes())
            .send()
            .unwrap()
            .status()
    }

    /// A group with one device.
    fn device(&self) -> Device {
        let keys = new_keys();
        let recovery = RecoveryKey::generate().unwrap().keys().unwrap();
        let (group, entry) = Group::create(&keys, &recovery, unix_seconds()).unwrap();
        let invitation = self.invite(unix_seconds());
        assert_eq!(self.create(&invitation, &entry), StatusCode::CREATED);
        Device::new(&self.url, keys, group)
    }
}

struct Device {
    url: String,
    client: Client,
    keys: SecretKeys,
    group: Group,
    sent: u64,
    last_of_kind: BTreeMap<Kind, u64>,
    progress: Progress,
    position: u64,
}

impl Device {
    fn new(url: &str, keys: SecretKeys, group: Group) -> Self {
        Self {
            url: url.into(),
            client: Client::new(),
            keys,
            group,
            sent: 0,
            last_of_kind: BTreeMap::new(),
            progress: Progress::default(),
            position: 0,
        }
    }

    fn request(&self, method: Method, path: &str, body: Vec<u8>) -> Response {
        let request = Request {
            server: &self.url,
            method: method.as_str(),
            path,
            body: &body,
        };
        let authorization = Authorization::new(&self.keys, &request, unix_seconds()).unwrap();
        self.client
            .request(method, format!("{}{path}", self.url))
            .header("Authorization", authorization.to_header())
            .body(body)
            .send()
            .unwrap()
    }

    fn get(&self, path: &str) -> Response {
        self.request(Method::GET, path, Vec::new())
    }

    fn post(&self, path: &str, body: Vec<u8>) -> StatusCode {
        self.request(Method::POST, path, body).status()
    }

    /// Adds another device to the group, which reads the list from the server.
    fn add(&mut self) -> Device {
        let keys = new_keys();
        let added = [keys.member().clone()];
        self.change(&Change {
            add_devices: &added,
            ..Change::default()
        });
        let mut device = Device::new(&self.url, keys, self.group.clone());
        device.read_entries();
        device
    }

    fn entry(&self, change: &Change) -> Entry {
        let keys = GroupKeys::unlock(&self.group, &self.keys).unwrap();
        self.group
            .next_entry(&self.keys, &keys, change, unix_seconds())
            .unwrap()
    }

    fn change(&mut self, change: &Change) {
        let entry = self.entry(change);
        let status = self.post("/v1/entries", entry.to_bytes());
        assert_eq!(status, StatusCode::NO_CONTENT);
        self.group.apply(&entry).unwrap();
    }

    fn read_entries(&mut self) {
        let entries = decode_list(&self.get("/v1/entries").bytes().unwrap()).unwrap();
        let entries: Vec<_> = entries
            .iter()
            .map(|entry| Entry::from_bytes(entry).unwrap())
            .collect();
        let group = Group::replay(&entries).unwrap();
        let (number, hash) = self.group.head();
        assert!(group.contains(number, &hash));
        self.group = group;
    }

    fn seal(&self, kind: Kind, position: &Position, data: &[u8]) -> Vec<u8> {
        let keys = GroupKeys::unlock(&self.group, &self.keys).unwrap();
        Sealed::new(&self.group, &keys, &self.keys, kind, position, data)
            .unwrap()
            .to_bytes()
    }

    fn next_batch(&self, kind: Kind, data: &[u8]) -> Vec<u8> {
        let position = Position::Batch {
            number: self.sent + 1,
            previous: self.last_of_kind.get(&kind).copied().unwrap_or_default(),
        };
        self.seal(kind, &position, data)
    }

    fn send(&mut self, kind: Kind, data: &[u8]) {
        let batch = self.next_batch(kind, data);
        assert_eq!(self.post("/v1/batches", batch), StatusCode::NO_CONTENT);
        self.sent += 1;
        self.last_of_kind.insert(kind, self.sent);
    }

    fn snapshot(&self, kind: Kind, covers: &[(&Device, u64)]) -> StatusCode {
        let covers = covers
            .iter()
            .map(|(device, number)| (device.keys.id(), *number));
        let snapshot = self.seal(kind, &Position::Snapshot(covers.collect()), b"snapshot");
        self.post("/v1/snapshots", snapshot)
    }

    fn page(&self) -> Page {
        let path = format!("/v1/batches?after={}", self.position);
        Page::from_bytes(&self.get(&path).bytes().unwrap()).unwrap()
    }

    fn apply(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        let keys = GroupKeys::unlock(&self.group, &self.keys).unwrap();
        let sealed = Sealed::from_bytes(sealed).unwrap();
        let opened: Opened = sealed.check(&self.group).unwrap().open(&keys).unwrap();
        let new = self.progress.is_new(&opened).unwrap();
        self.progress.advance(&opened);
        new.then(|| opened.content.unwrap().1.to_vec())
    }

    /// Reads everything new, as a browser would.
    fn receive(&mut self) -> Vec<Vec<u8>> {
        let mut contents = Vec::new();
        loop {
            let page = self.page();
            for snapshot in page.snapshots {
                let path = format!("/v1/snapshots/{snapshot}");
                contents.extend(self.apply(&self.get(&path).bytes().unwrap()));
            }
            for batch in page.batches {
                contents.extend(self.apply(&batch.sealed));
            }
            self.position = page.position;
            if page.more == 0 {
                return contents;
            }
        }
    }
}

fn contains(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

#[test]
fn two_devices_sync_and_the_server_learns_nothing() {
    let server = Server::start(Limits {
        page_bytes: 1500,
        ..Limits::default()
    });
    let mut first = server.device();
    let mut second = first.add();
    first.send(Kind::Bookmarks, MARKER);
    first.send(Kind::Settings, b"setting");
    second.send(Kind::Bookmarks, b"other");
    first.send(Kind::Bookmarks, b"third");
    let expected = [MARKER, b"setting", b"other", b"third"];
    // One page is not enough.
    assert_eq!(second.page().more, 1);
    assert_eq!(second.receive(), expected);
    assert_eq!(second.receive(), Vec::<Vec<u8>>::new());
    assert_eq!(first.receive(), expected);

    let stored = server.stored();
    assert!(contains(&stored, &first.keys.id()));
    assert!(!contains(&stored, MARKER));
    assert!(!contains(&stored, b"synthetic"));
}

#[test]
fn a_snapshot_replaces_batches() {
    let server = Server::start(Limits::default());
    let mut first = server.device();
    let mut second = first.add();
    first.send(Kind::Bookmarks, b"one");
    second.send(Kind::Bookmarks, b"two");
    first.send(Kind::Settings, b"setting");
    second.receive();
    first.send(Kind::Bookmarks, b"three");

    // What does not exist cannot be in it.
    assert_eq!(
        first.snapshot(Kind::Bookmarks, &[(&second, 2)]),
        StatusCode::BAD_REQUEST
    );
    let status = first.snapshot(Kind::Bookmarks, &[(&first, 1), (&second, 1)]);
    assert_eq!(status, StatusCode::NO_CONTENT);
    // One that has less would lose data.
    assert_eq!(
        second.snapshot(Kind::Bookmarks, &[(&first, 1)]),
        StatusCode::CONFLICT
    );

    // A new device needs the snapshot first, and one that has everything does not.
    let mut third = first.add();
    assert_eq!(
        third.receive(),
        [b"snapshot".as_slice(), b"setting", b"three"]
    );
    second.read_entries();
    assert_eq!(second.page().snapshots, [] as [u64; 0]);
    assert_eq!(second.receive(), [b"three"]);

    // The next snapshot replaces this one.
    let covers = [(&first, 3), (&second, 1)];
    assert_eq!(
        second.snapshot(Kind::Bookmarks, &covers),
        StatusCode::NO_CONTENT
    );
    let mut fourth = first.add();
    let page = fourth.page();
    assert_eq!((page.snapshots.len(), page.batches.len()), (1, 1));
    assert_eq!(fourth.receive(), [b"snapshot".as_slice(), b"setting"]);
}

#[test]
fn a_removed_device_learns_only_that() {
    let server = Server::start(Limits::default());
    let mut first = server.device();
    let mut second = first.add();
    second.send(Kind::Bookmarks, b"counts");
    second.send(Kind::Bookmarks, b"too late");
    let covers = [(&second, 2)];
    assert_eq!(
        first.snapshot(Kind::Bookmarks, &covers),
        StatusCode::NO_CONTENT
    );
    let old = first.next_batch(Kind::Settings, b"old key");
    first.change(&Change {
        remove_devices: &[(second.keys.id(), 1)],
        ..Change::default()
    });

    for path in ["/v1/batches", "/v1/snapshots/1"] {
        assert_eq!(second.get(path).status(), StatusCode::UNAUTHORIZED);
    }
    // The list ends with the entry that removed it.
    first.add();
    let read = |device: &Device, from: u64| {
        let answer = device.get(&format!("/v1/entries?from={from}"));
        assert_eq!(answer.status(), StatusCode::OK);
        let list = decode_list(&answer.bytes().unwrap()).unwrap();
        list.iter()
            .map(|entry| Entry::from_bytes(entry).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(read(&first, 0).len(), 4);
    let list = read(&second, 0);
    assert_eq!(list.len(), 3);
    assert!(!Group::replay(&list).unwrap().is_member(&second.keys.id()));
    assert_eq!(read(&second, 2).len(), 1);
    assert_eq!(read(&second, 3).len(), 0);
    assert_eq!(
        second.post("/v1/entries", Vec::new()),
        StatusCode::UNAUTHORIZED
    );
    let batch = second.next_batch(Kind::Bookmarks, b"");
    assert_eq!(second.post("/v1/batches", batch), StatusCode::UNAUTHORIZED);

    // New data needs the new key, and a snapshot can replace the one that had too much.
    assert_eq!(first.post("/v1/batches", old), StatusCode::CONFLICT);
    first.send(Kind::Settings, b"new key");
    let covers = [(&second, 1)];
    assert_eq!(
        first.snapshot(Kind::Bookmarks, &covers),
        StatusCode::NO_CONTENT
    );
    assert_eq!(first.add().receive(), [b"snapshot".as_slice(), b"new key"]);
}

#[test]
fn a_lost_answer_does_no_harm() {
    let server = Server::start(Limits::default());
    let mut first = server.device();
    let second = first.add();
    let batch = first.next_batch(Kind::Bookmarks, b"once");
    for _ in 0..2 {
        assert_eq!(
            first.post("/v1/batches", batch.clone()),
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(second.page().batches.len(), 1);
    // Another batch with the same number, a gap, and the batch of someone else.
    let other = first.next_batch(Kind::Bookmarks, b"twice");
    assert_eq!(first.post("/v1/batches", other), StatusCode::CONFLICT);
    first.sent = 5;
    let gap = first.next_batch(Kind::Bookmarks, b"gap");
    assert_eq!(first.post("/v1/batches", gap), StatusCode::CONFLICT);
    assert_eq!(second.post("/v1/batches", batch), StatusCode::UNAUTHORIZED);

    // Two devices change the list at the same time.
    let added = [new_keys().member().clone()];
    let change = Change {
        add_devices: &added,
        ..Change::default()
    };
    let (one, two) = (first.entry(&change), second.entry(&change));
    for _ in 0..2 {
        assert_eq!(
            first.post("/v1/entries", one.to_bytes()),
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        second.post("/v1/entries", two.to_bytes()),
        StatusCode::CONFLICT
    );
}

#[test]
fn waiting_ends_with_news() {
    let server = Server::start(Limits::default());
    let mut first = server.device();
    let second = first.add();
    let wait = |path: &'static str| {
        let start = Instant::now();
        let page = Page::from_bytes(&second.get(path).bytes().unwrap()).unwrap();
        (page.batches.len(), start.elapsed())
    };
    let (batches, time) = wait("/v1/batches?entries=2&wait=1");
    assert_eq!(batches, 0);
    assert!(time >= Duration::from_secs(1));
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| wait("/v1/batches?entries=2&wait=30"));
        std::thread::sleep(Duration::from_millis(300));
        first.send(Kind::Bookmarks, b"news");
        let (batches, time) = waiting.join().unwrap();
        assert_eq!(batches, 1);
        assert!(time < Duration::from_secs(10));
    });
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| wait("/v1/batches?after=1&entries=2&wait=30"));
        std::thread::sleep(Duration::from_millis(300));
        first.add();
        let (batches, time) = waiting.join().unwrap();
        assert_eq!(batches, 0);
        assert!(time < Duration::from_secs(10));
    });
}

#[test]
fn only_invited_groups_and_members_get_in() {
    let server = Server::start(Limits::default());
    let device = server.device();
    let keys = new_keys();
    let recovery = RecoveryKey::generate().unwrap().keys().unwrap();
    let (_, entry) = Group::create(&keys, &recovery, unix_seconds()).unwrap();
    assert_eq!(server.create("0000", &entry), StatusCode::FORBIDDEN);
    let old = server.invite(unix_seconds() - 8 * 24 * 60 * 60);
    assert_eq!(server.create(&old, &entry), StatusCode::FORBIDDEN);
    let invitation = server.invite(unix_seconds());
    assert_eq!(server.create(&invitation, &entry), StatusCode::CREATED);
    assert_eq!(server.create(&invitation, &entry), StatusCode::FORBIDDEN);
    // The same members in another group.
    let (_, entry) = Group::create(&keys, &recovery, unix_seconds()).unwrap();
    let invitation = server.invite(unix_seconds());
    assert_eq!(server.create(&invitation, &entry), StatusCode::CONFLICT);

    let stranger = new_keys();
    let stranger = Device::new(&server.url, stranger, device.group.clone());
    assert_eq!(
        stranger.get("/v1/entries").status(),
        StatusCode::UNAUTHORIZED
    );
    let other_url = Device {
        url: server.url.replace("127.0.0.1", "localhost"),
        ..Device::new(&server.url, device.keys, device.group)
    };
    assert_eq!(
        other_url.get("/v1/entries").status(),
        StatusCode::UNAUTHORIZED
    );
    let bare = Client::new().get(format!("{}/v1/entries", server.url));
    assert_eq!(bare.send().unwrap().status(), StatusCode::UNAUTHORIZED);
    let health = Client::new().get(format!("{}/v1/health", server.url));
    assert_eq!(health.send().unwrap().status(), StatusCode::NO_CONTENT);
}

#[test]
fn limits_hold() {
    let server = Server::start(Limits {
        bytes: 2000,
        devices: 2,
        ..Limits::default()
    });
    let mut first = server.device();
    let second = first.add();
    let added = [new_keys().member().clone()];
    let third = first.entry(&Change {
        add_devices: &added,
        ..Change::default()
    });
    assert_eq!(
        first.post("/v1/entries", third.to_bytes()),
        StatusCode::FORBIDDEN
    );

    first.send(Kind::Bookmarks, b"one");
    first.send(Kind::Bookmarks, b"two");
    let batch = first.next_batch(Kind::Bookmarks, b"three");
    let status = first.post("/v1/batches", batch);
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);
    // A snapshot makes room, although the storage is full.
    let covers = [(&first, 2)];
    assert_eq!(
        second.snapshot(Kind::Bookmarks, &covers),
        StatusCode::NO_CONTENT
    );
    first.send(Kind::Bookmarks, b"three");
    let too_long = vec![0; 2 * stainless_sync::MAX_BATCH];
    assert_eq!(
        first.post("/v1/batches", too_long),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let server = Server::start(Limits {
        requests: 3,
        ..Limits::default()
    });
    let device = server.device();
    let mut statuses: Vec<_> = (0..8).map(|_| device.get("/v1/entries").status()).collect();
    statuses.retain(|&status| status == StatusCode::TOO_MANY_REQUESTS);
    // Two when a new minute starts in between.
    assert!(statuses.len() >= 2);
}

#[test]
fn a_deleted_group_leaves_nothing() {
    let server = Server::start(Limits::default());
    let mut device = server.device();
    device.send(Kind::Bookmarks, b"gone");
    let status = device.snapshot(Kind::Bookmarks, &[(&device, 1)]);
    assert_eq!(status, StatusCode::NO_CONTENT);
    let id = *device.group.id();
    assert!(contains(&server.stored(), &id));
    let status = device
        .request(Method::DELETE, "/v1/group", Vec::new())
        .status();
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(device.get("/v1/entries").status(), StatusCode::UNAUTHORIZED);
    assert!(!contains(&server.stored(), &id));
}

#[test]
fn the_database_is_private_and_not_from_a_newer_server() {
    use std::os::unix::fs::PermissionsExt;
    let server = Server::start_with_file(Limits::default());
    let mode = Path::new(&server.database)
        .metadata()
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("newer.db");
    drop(Store::open(&path).unwrap());
    assert!(Store::open(&path).is_ok());
    let database = rusqlite::Connection::open(&path).unwrap();
    database.pragma_update(None, "user_version", 99).unwrap();
    assert!(Store::open(&path).is_err());
}

#[test]
fn a_new_device_joins_with_a_code() {
    let server = Server::start(Limits::default());
    let mut paired = server.device();
    paired.send(Kind::Bookmarks, MARKER);
    // Only so that the test device has one. It is replaced before it counts.
    let first_group = paired.group.clone();
    let code = PairingCode::generate().unwrap();
    let path = |side| {
        format!(
            "{}/v1/pairing/{}/{side}",
            server.url,
            to_hex(&code.mailbox())
        )
    };
    let client = Client::new();
    let read = |side, wait| {
        let url = format!("{}?wait={wait}", path(side));
        client.get(url).send().unwrap()
    };
    let put = |side, message: Vec<u8>| {
        let request = client.put(path(side)).body(message);
        request.send().unwrap().status()
    };

    // Only a member opens a mailbox.
    assert_eq!(put("request", vec![1]), StatusCode::NOT_FOUND);
    let open = client.post(format!("{}/v1/pairing", server.url));
    let status = open.body(code.mailbox().to_vec()).send().unwrap().status();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let status = paired.post("/v1/pairing", code.mailbox().to_vec());
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(read("request", 0).status(), StatusCode::NO_CONTENT);
    assert_eq!(put("other", vec![1]), StatusCode::NOT_FOUND);
    assert_eq!(
        put("request", vec![0; MAX_PAIRING + 1]),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    std::thread::scope(|scope| {
        let joined = scope.spawn(|| {
            // As the user types it on the new device.
            let code = PairingCode::from_text(&code.to_text()).unwrap();
            let keys = new_keys();
            let request = JoinRequest::new(&keys, "Synthetic Mac").unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let request = code.seal_request(&request).unwrap();
            assert_eq!(put("request", request.clone()), StatusCode::NO_CONTENT);
            // Again after a lost answer, and someone else with the same code.
            assert_eq!(put("request", request), StatusCode::NO_CONTENT);
            assert_eq!(put("request", vec![1]), StatusCode::CONFLICT);

            let answer = code.open_answer(&read("answer", 30).bytes().unwrap());
            let mut device = Device::new(&server.url, keys, first_group.clone());
            device.read_entries();
            let member = device.keys.id();
            answer.unwrap().check(&device.group, &member).unwrap();
            device
        });

        let request = code
            .open_request(&read("request", 30).bytes().unwrap())
            .unwrap();
        assert_eq!(request.name, "Synthetic Mac");
        paired.change(&Change {
            add_devices: &[request.member],
            ..Change::default()
        });
        let answer = code.seal_answer(&JoinAnswer::new(&paired.group)).unwrap();
        assert_eq!(put("answer", answer), StatusCode::NO_CONTENT);
        assert_eq!(joined.join().unwrap().receive(), [MARKER]);
    });
}

/// What is between two texts.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = text.split_once(start).unwrap();
    rest.split_once(end).unwrap().0
}

#[test]
fn the_dashboard_needs_the_password_and_its_own_page() {
    let server = Server::start(Limits::default());
    let ask = |method: Method, path: &str| {
        Client::new().request(method, format!("{}{path}", server.dashboard))
    };
    let bare = ask(Method::GET, "/").send().unwrap();
    assert_eq!(bare.status(), StatusCode::UNAUTHORIZED);
    assert!(bare.headers().contains_key("www-authenticate"));
    for path in ["/v1/health", "/v1/entries"] {
        let answer = server.dashboard(Method::GET, path);
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
    }
    // The port for devices has no dashboard.
    let other_port = Client::new().get(&server.url).send().unwrap();
    assert_eq!(other_port.status(), StatusCode::NOT_FOUND);

    let known = |method, path| ask(method, path).basic_auth("", Some(PASSWORD));
    let page = known(Method::GET, "/").send().unwrap();
    let policy = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.starts_with("default-src 'none'"));
    assert_eq!(page.headers()["cache-control"], "no-store");
    for origin in ["https://synthetic.example", "null", "http://127.0.0.1"] {
        let answer = known(Method::POST, "/invitations").header("Origin", origin);
        assert_eq!(answer.send().unwrap().status(), StatusCode::FORBIDDEN);
    }
    let no_origin = known(Method::POST, "/invitations").send().unwrap();
    assert_eq!(no_origin.status(), StatusCode::FORBIDDEN);
    assert!(server.page().contains("No invitation is open"));

    let mut refused = 0;
    // In 2 minutes at most.
    for _ in 0..21 {
        let wrong = ask(Method::GET, "/").basic_auth("admin", Some("a wrong password"));
        match wrong.send().unwrap().status() {
            StatusCode::UNAUTHORIZED => {}
            StatusCode::TOO_MANY_REQUESTS => refused += 1,
            other => panic!("{other}"),
        }
    }
    assert!(refused > 0);
}

#[test]
fn the_dashboard_makes_and_revokes_invitations() {
    let server = Server::start(Limits::default());
    let new_group = |invitation: &str| {
        let recovery = RecoveryKey::generate().unwrap().keys().unwrap();
        let (_, entry) = Group::create(&new_keys(), &recovery, unix_seconds()).unwrap();
        server.create(invitation, &entry)
    };
    let page = server.click("/invitations");
    let invitation = between(&page, "New invitation: <code>", "</code>");
    assert!(!server.page().contains(invitation));
    assert_eq!(new_group(invitation), StatusCode::CREATED);
    assert!(server.page().contains("No invitation is open"));

    let page = server.click("/invitations");
    let invitation = between(&page, "New invitation: <code>", "</code>");
    let revoke = between(&page, "action=\"/invitations/", "\"");
    let page = server.click(&format!("/invitations/{revoke}"));
    assert!(page.contains("No invitation is open"));
    assert_eq!(new_group(invitation), StatusCode::FORBIDDEN);
}

#[test]
fn a_blocked_device_waits_until_it_is_allowed_again() {
    let server = Server::start(Limits::default());
    let mut first = server.device();
    let mut second = first.add();
    second.send(Kind::Bookmarks, b"before");
    let id = to_hex(&second.keys.id());
    let page = server.page();
    assert!(page.contains(&format!("/devices/{id}/block")));
    assert!(page.contains(&to_hex(first.group.id())));
    // The recovery key is no device.
    assert_eq!(page.matches("Allowed").count(), 2);

    let batch = second.next_batch(Kind::Bookmarks, b"while blocked");
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let start = Instant::now();
            let status = second.get("/v1/batches?after=1&entries=2&wait=30").status();
            (status, start.elapsed())
        });
        std::thread::sleep(Duration::from_millis(500));
        let page = server.click(&format!("/devices/{id}/block"));
        assert!(page.contains(&format!("/devices/{id}/unblock")));
        let (status, time) = waiting.join().unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(time < Duration::from_secs(20));
    });
    assert_eq!(second.get("/v1/entries").status(), StatusCode::FORBIDDEN);
    assert_eq!(
        second.post("/v1/batches", batch.clone()),
        StatusCode::FORBIDDEN
    );
    assert_eq!(first.get("/v1/entries").status(), StatusCode::OK);

    server.click(&format!("/devices/{id}/unblock"));
    assert_eq!(second.post("/v1/batches", batch), StatusCode::NO_CONTENT);
    let unknown = to_hex(&[7; 16]);
    for path in [unknown.as_str(), "7", "x"] {
        let answer = server.dashboard(Method::POST, &format!("/devices/{path}/block"));
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
    }
}

#[test]
fn a_downloaded_backup_works_on_another_server() {
    let server = Server::start_with_file(Limits::default());
    let mut device = server.device();
    // More than one part of the download.
    for _ in 0..5 {
        device.send(Kind::Bookmarks, &[b'x'; 500_000]);
    }
    let answer = server.dashboard(Method::POST, "/backup");
    assert_eq!(answer.status(), StatusCode::OK);
    let length = answer.content_length().unwrap();
    let backup = answer.bytes().unwrap();
    assert_eq!(length, backup.len() as u64);
    let names: Vec<_> = std::fs::read_dir(server.folder.path())
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        names.iter().all(|name| name.starts_with("sync.db")),
        "{names:?}"
    );

    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("sync.db");
    std::fs::write(&path, backup).unwrap();
    let mut store = Store::open(&path).unwrap();
    let overview = store.overview(unix_seconds()).unwrap();
    assert_eq!(overview.group_count, 1);
    assert_eq!(overview.groups[0].id, *device.group.id());
    let page = store.page(device.group.id(), 0, &Limits::default());
    assert_eq!(page.unwrap().position, 5);
}

#[test]
fn a_database_of_the_first_server_still_works() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("sync.db");
    let database = rusqlite::Connection::open(&path).unwrap();
    database
        .execute_batch(include_str!("../src/schema.sql"))
        .unwrap();
    database.pragma_update(None, "user_version", 1).unwrap();
    database
        .execute_batch(
            "INSERT INTO groups (id) VALUES (zeroblob(16));
             INSERT INTO members (id, group_id) VALUES (zeroblob(16), zeroblob(16));",
        )
        .unwrap();
    drop(database);
    for _ in 0..2 {
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.group_of(&[0; 16]).unwrap(), [0; 16]);
        store.set_blocked(&[0; 16], true).unwrap();
        assert!(store.group_of(&[0; 16]).is_err());
        store.set_blocked(&[0; 16], false).unwrap();
    }
}

#[test]
#[ignore = "needs a PostgreSQL in STAINLESS_SYNC_TEST_POSTGRES"]
fn postgres_serves_one_server_and_may_restart() {
    let server = Server::start_with(
        Limits::default(),
        tempfile::tempdir().unwrap(),
        new_postgres_database().unwrap(),
    );
    let is_taken = || {
        let mut other = Store::connect(&server.database).unwrap();
        let error = other.lock_for_server().unwrap_err();
        error.to_string().contains("Another sync server")
    };
    assert!(is_taken());
    let mut device = server.device();
    device.send(Kind::Bookmarks, b"before");

    let mut client = postgres_client(&server.database);
    let ended = client
        .execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
            &[],
        )
        .unwrap();
    assert!(ended > 0);
    // The first request can be the one that notices it.
    let batch = device.next_batch(Kind::Bookmarks, b"after");
    let sent = (0..5).any(|_| {
        std::thread::sleep(Duration::from_millis(200));
        device.post("/v1/batches", batch.clone()) == StatusCode::NO_CONTENT
    });
    assert!(sent);
    assert!(is_taken());
    assert!(server.page().contains("pg_dump"));
    let backup = server.dashboard(Method::POST, "/backup");
    assert_eq!(backup.status(), StatusCode::NOT_FOUND);
}
