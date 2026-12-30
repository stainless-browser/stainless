//! Connects to a WireGuard server that the test runs on this computer. Behind it are a DNS server
//! and web servers at addresses that exist only inside the tunnel.

use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Address, Ipv6Address};
use stainless_vpn::{Config, OpenError, Password, State, Tunnel, serve};
use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CLIENT_KEY: [u8; 32] = [11; 32];
const SERVER_KEY: [u8; 32] = [22; 32];
const SHARED_KEY: [u8; 32] = [33; 32];
const DNS: &str = "10.9.0.1";
const SITE: Ipv4Address = Ipv4Address::new(203, 0, 113, 10);
const SITE_V6: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10);
const LARGE: usize = 3_000_000;

#[derive(Default)]
struct Queues(VecDeque<Vec<u8>>, VecDeque<Vec<u8>>);
struct In(Vec<u8>);
struct Out<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for In {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}
impl TxToken for Out<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, write: F) -> R {
        let mut packet = vec![0; length];
        let result = write(&mut packet);
        self.0.push_back(packet);
        result
    }
}
impl Device for Queues {
    type RxToken<'a> = In;
    type TxToken<'a> = Out<'a>;
    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(In, Out<'_>)> {
        Some((In(self.0.pop_front()?), Out(&mut self.1)))
    }
    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Out<'_>> {
        Some(Out(&mut self.1))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = 1420;
        capabilities
    }
}

struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    /// Drops everything, as a network that is gone.
    silent: Arc<AtomicBool>,
    names: Arc<Mutex<Vec<String>>>,
    requests: Arc<Mutex<Vec<String>>>,
    /// Where the datagrams of the tunnel come from.
    seen: Arc<Mutex<Vec<SocketAddr>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start() -> Self {
        Self::start_at("127.0.0.1:0".parse().unwrap(), &CLIENT_KEY)
    }

    fn start_at(address: SocketAddr, client: &[u8; 32]) -> Self {
        let socket = UdpSocket::bind(address).unwrap();
        let mut server = Self {
            address: socket.local_addr().unwrap(),
            stop: Arc::default(),
            silent: Arc::default(),
            names: Arc::default(),
            requests: Arc::default(),
            seen: Arc::default(),
            thread: None,
        };
        let client = PublicKey::from(&StaticSecret::from(*client));
        let (stop, silent) = (server.stop.clone(), server.silent.clone());
        let (names, requests) = (server.names.clone(), server.requests.clone());
        let seen = server.seen.clone();
        server.thread = Some(std::thread::spawn(move || {
            run_server(&socket, client, &stop, &silent, &names, &requests, &seen);
        }));
        server
    }

    /// Lookups are repeated until the tunnel is there.
    fn names(&self) -> Vec<String> {
        let mut names = self.names.lock().unwrap().clone();
        names.dedup();
        names
    }

    fn config(&self) -> String {
        config(self.address, "10.9.0.2/32", "0.0.0.0/0")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let result = self.thread.take().unwrap().join();
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}

fn config(endpoint: SocketAddr, addresses: &str, allowed: &str) -> String {
    let public = PublicKey::from(&StaticSecret::from(SERVER_KEY));
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {addresses}\nDNS = {DNS}\n\
         [Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = {endpoint}\nAllowedIPs = {allowed}\n",
        STANDARD.encode(CLIENT_KEY),
        STANDARD.encode(public.as_bytes()),
        STANDARD.encode(SHARED_KEY),
    )
}

fn run_server(
    socket: &UdpSocket,
    client: PublicKey,
    stop: &AtomicBool,
    silent: &AtomicBool,
    names: &Mutex<Vec<String>>,
    requests: &Mutex<Vec<String>>,
    seen: &Mutex<Vec<SocketAddr>>,
) {
    socket
        .set_read_timeout(Some(Duration::from_millis(2)))
        .unwrap();
    let key = StaticSecret::from(SERVER_KEY);
    let mut wireguard = Tunn::new(key, client, Some(SHARED_KEY), None, 7, None);
    let started = Instant::now();
    let mut queues = Queues::default();
    let settings = smoltcp::iface::Config::new(HardwareAddress::Ip);
    let mut interface = Interface::new(settings, &mut queues, smoltcp::time::Instant::ZERO);
    interface.update_ip_addrs(|addresses| {
        addresses.push(IpCidr::new(SITE.into(), 32)).unwrap();
        addresses.push(IpCidr::new(SITE_V6.into(), 128)).unwrap();
    });
    interface.set_any_ip(true);
    let routes = interface.routes_mut();
    routes.add_default_ipv4_route(SITE).unwrap();
    routes.add_default_ipv6_route(SITE_V6).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 8192]);
    let mut dns = udp::Socket::new(buffer(), buffer());
    dns.bind(53).unwrap();
    let dns = sockets.add(dns);
    let sites: Vec<_> = (0..24)
        .map(|index| {
            let buffer = || tcp::SocketBuffer::new(vec![0; 65_536]);
            let port = if index < 12 { 80 } else { 443 };
            (port, sockets.add(tcp::Socket::new(buffer(), buffer())))
        })
        .collect();
    let mut answers: Vec<Option<Vec<u8>>> = vec![None; sites.len()];
    let mut heads: Vec<Vec<u8>> = vec![Vec::new(); sites.len()];
    let mut from = None;
    let mut datagram = vec![0; 65_535];
    let mut output = vec![0; 65_535];
    while !stop.load(Ordering::Acquire) {
        for _ in 0..64 {
            let Ok((length, sender)) = socket.recv_from(&mut datagram) else {
                break;
            };
            seen.lock().unwrap().push(sender);
            if silent.load(Ordering::Acquire) {
                continue;
            }
            from = Some(sender);
            let mut input = &datagram[..length];
            loop {
                match wireguard.decapsulate(None, input, &mut output) {
                    TunnResult::WriteToNetwork(answer) => {
                        socket.send_to(answer, sender).unwrap();
                    }
                    TunnResult::WriteToTunnelV4(packet, _)
                    | TunnResult::WriteToTunnelV6(packet, _) => {
                        queues.0.push_back(packet.to_vec());
                        break;
                    }
                    _ => break,
                }
                input = &[];
            }
        }
        let now = smoltcp::time::Instant::from_micros(started.elapsed().as_micros() as i64);
        interface.poll(now, &mut queues, &mut sockets);
        let dns = sockets.get_mut::<udp::Socket>(dns);
        while let Ok((query, meta)) = dns.recv() {
            let query = query.to_vec();
            if let Some(answer) = answer_name(&query, names) {
                dns.send_slice(&answer, meta).unwrap();
            }
        }
        for (index, (port, handle)) in sites.iter().enumerate() {
            let site = sockets.get_mut::<tcp::Socket>(*handle);
            if !site.is_open() {
                answers[index] = None;
                heads[index].clear();
                site.listen(*port).unwrap();
                continue;
            }
            if answers[index].is_none() && site.can_recv() {
                let head = &mut heads[index];
                site.recv(|data| {
                    head.extend_from_slice(data);
                    (data.len(), ())
                })
                .unwrap();
                answers[index] = answer_request(head, requests);
            }
            if let Some(answer) = &mut answers[index] {
                let sent = site.send_slice(answer).unwrap_or(0);
                answer.drain(..sent);
                if answer.is_empty() && site.send_queue() == 0 {
                    if heads[index].starts_with(b"GET /broken") {
                        site.abort();
                    } else {
                        site.close();
                    }
                }
            }
        }
        interface.poll(now, &mut queues, &mut sockets);
        while let Some(packet) = queues.1.pop_front() {
            if let (TunnResult::WriteToNetwork(datagram), Some(to)) =
                (wireguard.encapsulate(&packet, &mut output), from)
                && !silent.load(Ordering::Acquire)
            {
                let _ = socket.send_to(datagram, to);
            }
        }
    }
}

/// Knows site.example (IPv4) and six.example (IPv6).
fn answer_name(query: &[u8], names: &Mutex<Vec<String>>) -> Option<Vec<u8>> {
    let mut at = 12;
    let mut labels = Vec::new();
    while *query.get(at)? != 0 {
        let length = usize::from(query[at]);
        labels.push(String::from_utf8_lossy(query.get(at + 1..=at + length)?).into_owned());
        at += length + 1;
    }
    let question = query.get(12..at + 5)?;
    let kind = u16::from_be_bytes([query[at + 1], query[at + 2]]);
    let name = labels.join(".");
    names.lock().unwrap().push(format!("{name} {kind}"));
    let data = match (name.as_str(), kind) {
        ("site.example", 1) => Some(SITE.octets().to_vec()),
        ("six.example", 28) => Some(SITE_V6.octets().to_vec()),
        ("silent.example", _) => return None,
        _ => None,
    };
    let mut answer = query[..2].to_vec();
    answer.extend([0x81, if data.is_some() { 0x80 } else { 0x83 }, 0, 1]);
    answer.extend([0, u8::from(data.is_some()), 0, 0, 0, 0]);
    answer.extend(question);
    if let Some(data) = data {
        answer.extend([0xc0, 12]);
        answer.extend(kind.to_be_bytes());
        answer.extend([0, 1, 0, 0, 0, 60]);
        answer.extend((data.len() as u16).to_be_bytes());
        answer.extend(data);
    }
    Some(answer)
}

/// Something that is not HTTP comes back as it is, after its line is complete.
fn answer_request(head: &[u8], requests: &Mutex<Vec<String>>) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(head);
    if let Some(echo) = text.strip_prefix("echo ") {
        return echo.ends_with('\n').then(|| echo.as_bytes().to_vec());
    }
    let (first, body) = text.split_once("\r\n\r\n")?;
    let length = first
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .map_or(0, |length| length.parse().unwrap());
    if body.len() < length {
        return None;
    }
    requests.lock().unwrap().push(text.clone().into_owned());
    let path = first.split(' ').nth(1)?;
    Some(match path {
        "/large" => {
            let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {LARGE}\r\n\r\n");
            answer.extend((0..LARGE).map(|index| char::from(b'a' + (index % 26) as u8)));
            answer.into_bytes()
        }
        "/broken" => b"HTTP/1.1 200 OK\r\n\r\nhalf".to_vec(),
        "/early" => {
            b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: 2\r\n\r\nok".to_vec()
        }
        _ => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
    })
}

struct Client {
    tunnel: Arc<Tunnel>,
    proxy: SocketAddr,
}

impl Client {
    async fn start(text: &str) -> Self {
        let tunnel = Arc::new(Tunnel::start(Config::parse(text).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let password = Arc::new(Password::new("stainless", "synthetic"));
        tokio::spawn(serve(listener, tunnel.clone(), password));
        Self { tunnel, proxy }
    }

    async fn wait_for(&self, state: State) {
        let mut states = self.tunnel.state();
        let wait = states.wait_for(|now| *now == state);
        tokio::time::timeout(Duration::from_secs(25), wait)
            .await
            .unwrap_or_else(|_| panic!("never {state:?}"))
            .unwrap();
    }

    async fn send(&self, request: &str) -> std::io::Result<String> {
        let password = STANDARD.encode("stainless:synthetic");
        let request = request.replace("AUTH", &format!("Proxy-Authorization: Basic {password}"));
        let mut proxy = TcpStream::connect(self.proxy).await?;
        proxy.write_all(request.as_bytes()).await?;
        let mut answer = Vec::new();
        proxy.read_to_end(&mut answer).await?;
        Ok(String::from_utf8(answer).unwrap())
    }

    async fn get(&self, url: &str) -> String {
        self.send(&format!("GET {url} HTTP/1.1\r\nHost: x\r\nAUTH\r\n\r\n"))
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn pages_go_through_the_tunnel() {
    let server = Server::start();
    let started = Instant::now();
    let client = Client::start(&server.config()).await;
    // Before the VPN is on, a request waits for it.
    let answer = client
        .send("GET http://site.example/a?b=c HTTP/1.1\r\nHost: site.example\r\nAUTH\r\nProxy-Connection: keep-alive\r\nX-Kept: 1\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(*client.tunnel.state().borrow(), State::On);
    // WireGuard repeats a lost handshake after five seconds. None may get lost here.
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(
        answer,
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
    );
    let echo = client
        .send("CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\nAUTH\r\n\r\necho bytes\n")
        .await
        .unwrap();
    assert_eq!(echo, "HTTP/1.1 200 Connection established\r\n\r\nbytes\n");
    // The site gets the request without what is for the proxy.
    assert_eq!(
        *server.requests.lock().unwrap(),
        ["GET /a?b=c HTTP/1.1\r\nHost: site.example\r\nX-Kept: 1\r\nConnection: close\r\n\r\n"]
    );
    assert_eq!(server.names(), ["site.example 1"]);
    // Everything was one connection to the server.
    let mut seen = server.seen.lock().unwrap().clone();
    seen.dedup();
    assert_eq!(seen.len(), 1);
}

#[tokio::test]
async fn large_answers_and_uploads_arrive_complete() {
    let server = Server::start();
    let client = Client::start(&server.config()).await;
    let many = (0..4).map(|_| client.get("http://203.0.113.10/large"));
    for answer in futures_util::future::join_all(many).await {
        let (_, body) = answer.split_once("\r\n\r\n").unwrap();
        assert_eq!(body.len(), LARGE);
        assert!(
            body.bytes()
                .enumerate()
                .all(|(at, c)| c == b'a' + (at % 26) as u8)
        );
    }
    let body = "x".repeat(300_000);
    let answer = client
        .send(&format!(
            "POST http://203.0.113.10/ HTTP/1.1\r\nAUTH\r\nContent-Length: 300000\r\n\r\n{body}"
        ))
        .await
        .unwrap();
    assert!(answer.ends_with("hello"));
    assert!(
        server
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .ends_with(&body)
    );
    // Literal addresses need no lookup.
    assert!(server.names.lock().unwrap().is_empty());
}

#[tokio::test]
async fn answers_end_the_connection_and_show_when_they_broke_off() {
    let server = Server::start();
    let client = Client::start(&server.config()).await;
    assert_eq!(
        client.get("http://site.example/early").await,
        "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\nConnection: close\r\n\r\n\
         HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    );
    let request = "GET http://site.example/broken HTTP/1.1\r\nAUTH\r\n\r\n";
    let error = client.send(request).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn only_the_browser_can_use_it() {
    let server = Server::start();
    let client = Client::start(&server.config()).await;
    client.wait_for(State::On).await;
    for wrong in [
        "X: 1",
        "Proxy-Authorization: Basic c3RhaW5sZXNzOndyb25n",
        "Proxy-Authorization: x",
    ] {
        for line in ["GET http://site.example/", "CONNECT site.example:443"] {
            let answer = client
                .send(&format!("{line} HTTP/1.1\r\n{wrong}\r\n\r\n"))
                .await
                .unwrap();
            assert!(answer.starts_with("HTTP/1.1 407 "), "{answer}");
            assert!(answer.contains("Proxy-Authenticate: Basic "));
        }
    }
    assert!(server.names.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refuses_requests_that_it_could_send_wrongly() {
    let server = Server::start();
    let client = Client::start(&server.config()).await;
    for (request, status) in [
        ("GET / HTTP/1.1\r\nAUTH\r\n\r\n", "400"),
        ("GET https://site.example/ HTTP/1.1\r\nAUTH\r\n\r\n", "400"),
        (
            "GET http://user@site.example/ HTTP/1.1\r\nAUTH\r\n\r\n",
            "400",
        ),
        ("CONNECT site.example HTTP/1.1\r\nAUTH\r\n\r\n", "400"),
        ("CONNECT site.example:0 HTTP/1.1\r\nAUTH\r\n\r\n", "400"),
        (
            "POST http://site.example/ HTTP/1.1\r\nAUTH\r\nContent-Length: +1\r\n\r\n",
            "400",
        ),
        (
            "POST http://site.example/ HTTP/1.1\r\nAUTH\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "400",
        ),
        (
            "POST http://site.example/ HTTP/1.1\r\nAUTH\r\nTransfer-Encoding: chunked\r\n\r\n",
            "501",
        ),
        (
            "GET http://missing.example/ HTTP/1.1\r\nAUTH\r\n\r\n",
            "502",
        ),
        ("CONNECT 203.0.113.10:81 HTTP/1.1\r\nAUTH\r\n\r\n", "502"),
    ] {
        let answer = client.send(request).await.unwrap();
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{request}{answer}"
        );
    }
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn uses_ipv6_only_if_the_vpn_carries_it() {
    let server = Server::start();
    let without = Client::start(&server.config()).await;
    for host in ["2001:db8::a", "[2001:db8::a]"] {
        let error = without.tunnel.open(host, 443).await.err();
        assert_eq!(error, Some(OpenError::NoRoute));
    }
    let error = without.tunnel.open("six.example", 443).await.err();
    assert_eq!(error, Some(OpenError::NotFound));
    assert_eq!(server.names(), ["six.example 1"]);
    drop(without);

    let text = config(
        server.address,
        "10.9.0.2/32, fd00::2/128",
        "0.0.0.0/0, ::/0",
    );
    let with = Client::start(&text).await;
    assert!(with.get("http://six.example/").await.ends_with("hello"));
    assert!(with.get("http://[2001:db8::a]/").await.ends_with("hello"));
}

#[tokio::test]
async fn a_wrong_key_never_connects() {
    let server = Server::start_at("127.0.0.1:0".parse().unwrap(), &[44; 32]);
    let client = Client::start(&server.config()).await;
    client.wait_for(State::NoAnswer).await;
    assert!(server.names.lock().unwrap().is_empty());
}

#[tokio::test]
async fn says_when_the_server_has_no_address() {
    let text = config("127.0.0.1:1".parse().unwrap(), "10.9.0.2/32", "0.0.0.0/0")
        .replace("127.0.0.1:1", "synthetic-vpn.invalid:51820");
    let client = Client::start(&text).await;
    client.wait_for(State::ServerNotFound).await;
}

#[tokio::test]
async fn tries_each_address_of_the_server() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let server = Server::start_at(address.parse().unwrap(), &CLIENT_KEY);
        let name = format!("localhost:{}", server.address.port());
        let config = server.config().replace(&server.address.to_string(), &name);
        let client = Client::start(&config).await;
        client.wait_for(State::On).await;
    }
}

#[tokio::test]
async fn nothing_gets_out_while_the_server_is_gone_and_it_comes_back() {
    let server = Server::start();
    let client = Client::start(&server.config()).await;
    client.wait_for(State::On).await;
    server.silent.store(true, Ordering::Release);
    let waiting = client.get("http://site.example/later");
    tokio::pin!(waiting);
    let early = tokio::time::timeout(Duration::from_secs(3), &mut waiting).await;
    assert!(early.is_err(), "answered without the server");
    server.silent.store(false, Ordering::Release);
    assert!(waiting.await.ends_with("hello"));
}

#[tokio::test]
async fn connects_again_to_a_server_that_was_restarted() {
    let server = Server::start();
    let (address, text) = (server.address, server.config());
    drop(server);
    // The port is closed at first, which the system reports.
    let client = Client::start(&text).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _server = Server::start_at(address, &CLIENT_KEY);
    client.wait_for(State::On).await;
    assert!(client.get("http://site.example/").await.ends_with("hello"));
}

#[tokio::test]
async fn two_vpns_at_once_stay_apart() {
    let (first, second) = (Server::start(), Server::start());
    let one = Client::start(&first.config()).await;
    let two = Client::start(&second.config()).await;
    assert!(one.get("http://site.example/one").await.ends_with("hello"));
    assert!(two.get("http://site.example/two").await.ends_with("hello"));
    for (server, path) in [(&first, "/one"), (&second, "/two")] {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains(path));
    }
    assert_ne!(one.proxy, two.proxy);
}

#[tokio::test]
#[ignore = "takes four minutes, longer than a session of WireGuard"]
async fn stays_on_without_use() {
    let server = Server::start();
    let client = Client::start(&server.config()).await;
    client.wait_for(State::On).await;
    let mut states = client.tunnel.state();
    states.mark_unchanged();
    let changed = tokio::time::timeout(Duration::from_secs(240), states.changed()).await;
    assert!(changed.is_err(), "now {:?}", *states.borrow());
    assert!(client.get("http://site.example/").await.ends_with("hello"));
}
