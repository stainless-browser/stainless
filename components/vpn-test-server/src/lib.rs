//! A WireGuard server for tests, with a DNS server and web servers at addresses that exist only
//! inside the tunnel.

use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const CLIENT_KEY: [u8; 32] = [11; 32];
const SERVER_KEY: [u8; 32] = [22; 32];
pub const SHARED_KEY: [u8; 32] = [33; 32];
const DNS: &str = "10.9.0.1";
const SITE: Ipv4Address = Ipv4Address::new(203, 0, 113, 10);
const SITE_V6: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10);
pub const LARGE: usize = 3_000_000;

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

pub struct Server {
    pub address: SocketAddr,
    stop: Arc<AtomicBool>,
    /// Drops everything, as a network that is gone.
    pub silent: Arc<AtomicBool>,
    pub names: Arc<Mutex<Vec<String>>>,
    pub requests: Arc<Mutex<Vec<String>>>,
    /// Where the datagrams of the tunnel come from.
    pub seen: Arc<Mutex<Vec<SocketAddr>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    pub fn start() -> Self {
        Self::start_at("127.0.0.1:0".parse().unwrap(), &CLIENT_KEY)
    }

    pub fn start_at(address: SocketAddr, client: &[u8; 32]) -> Self {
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
    pub fn names(&self) -> Vec<String> {
        let mut names = self.names.lock().unwrap().clone();
        names.dedup();
        names
    }

    pub fn config(&self) -> String {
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

pub fn config(endpoint: SocketAddr, addresses: &str, allowed: &str) -> String {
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
            let mut site = tcp::Socket::new(buffer(), buffer());
            // Before the first packet, or a fast client is refused.
            site.listen(port).unwrap();
            (port, sockets.add(site))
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
        if let (TunnResult::WriteToNetwork(datagram), Some(to)) =
            (wireguard.update_timers(&mut output), from)
            && !silent.load(Ordering::Acquire)
        {
            let _ = socket.send_to(datagram, to);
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

/// Something that is not HTTP comes back as it is, after its line is complete. There is no TLS.
fn answer_request(head: &[u8], requests: &Mutex<Vec<String>>) -> Option<Vec<u8>> {
    const TLS_HANDSHAKE: u8 = 0x16;
    if head.first() == Some(&TLS_HANDSHAKE) {
        return Some(Vec::new());
    }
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
