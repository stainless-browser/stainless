//! The WireGuard connection, and TCP and DNS inside it. One task owns all of it.

use crate::config::{Config, Endpoint, is_name};
use boringtun::noise::{Tunn, TunnResult, errors::WireGuardError};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::dns::{self, GetQueryResultError, QueryHandle};
use smoltcp::socket::tcp::{self, CongestionControl, RecvError};
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr};
use stainless_local_proxy::{Broken, Destination, Failure, Network};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// A session of WireGuard ends after this time without a new handshake.
const SESSION: Duration = Duration::from_secs(180);
/// WireGuard itself renews only a session in use. Doing it always shows whether the server is there.
const RENEW_AFTER: Duration = Duration::from_secs(120);
/// WireGuard confirms data after ten seconds if there is nothing else to send.
const NO_ANSWER_AFTER: Duration = Duration::from_secs(15);
/// Then the name of the server is looked up again, as the network may be another one.
const START_OVER_AFTER: Duration = Duration::from_secs(30);
const RETRY_AFTER: Duration = Duration::from_secs(2);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(250);
const MAX_CONNECTIONS: usize = 512;
const RECEIVE_BUFFER: usize = 256 * 1024;
const SEND_BUFFER: usize = 128 * 1024;
const CHUNK: usize = 16 * 1024;
const QUEUED_CHUNKS: usize = 4;
const MAX_DATAGRAM: usize = 65_535;
const FIRST_LOCAL_PORT: u16 = 49_152;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    Connecting,
    /// The server answered a handshake in the last three minutes, and what was sent since then.
    On,
    /// The address or the keys are wrong, or the server or the network is down. WireGuard servers do
    /// not say which.
    NoAnswer,
    /// This computer cannot find the name of the server.
    ServerNotFound,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum OpenError {
    #[error("The name was not found through the VPN")]
    NotFound,
    #[error("The VPN has no way to that address")]
    NoRoute,
    #[error("The site refused the connection")]
    Refused,
    #[error("The VPN or the site did not answer in time")]
    TimedOut,
    #[error("The VPN has too many open connections")]
    TooMany,
    #[error("The VPN has stopped")]
    Stopped,
}

/// Ends with everything in it when dropped.
pub struct Tunnel {
    opens: mpsc::Sender<Open>,
    state: watch::Receiver<State>,
    task: JoinHandle<()>,
}

struct Open {
    host: String,
    port: u16,
    reply: oneshot::Sender<Result<Stream, OpenError>>,
}

/// A TCP connection inside the VPN.
pub type Stream = stainless_local_proxy::Stream<Reader, Writer>;

pub struct Reader {
    chunks: mpsc::Receiver<Vec<u8>>,
    wake: Arc<Notify>,
}

/// Ends its direction of the connection when dropped.
pub struct Writer {
    chunks: Option<mpsc::Sender<Vec<u8>>>,
    wake: Arc<Notify>,
}

impl Network for Tunnel {
    const NAME: &str = "VPN";
    type Reader = Reader;
    type Writer = Writer;

    async fn open(&self, to: &Destination) -> Result<Stream, Failure> {
        Self::open(self, &to.host, to.port).await.map_err(|error| {
            let reason = error.to_string();
            match error {
                OpenError::TimedOut => Failure::TimedOut(reason),
                OpenError::TooMany | OpenError::Stopped => Failure::Unavailable(reason),
                _ => Failure::Failed(reason),
            }
        })
    }
}

impl Tunnel {
    /// Has to be called inside a Tokio runtime.
    pub fn start(config: Config) -> Self {
        let (opens, requests) = mpsc::channel(64);
        let (report, state) = watch::channel(State::Connecting);
        let driver = Driver::new(config, requests, report);
        Self {
            opens,
            state,
            task: tokio::spawn(driver.run()),
        }
    }

    pub fn state(&self) -> watch::Receiver<State> {
        self.state.clone()
    }

    /// Names are looked up inside the VPN, never by this computer.
    pub async fn open(&self, host: &str, port: u16) -> Result<Stream, OpenError> {
        let (reply, answer) = oneshot::channel();
        let open = Open {
            host: host.to_owned(),
            port,
            reply,
        };
        tokio::time::timeout(OPEN_TIMEOUT, async {
            self.opens
                .send(open)
                .await
                .map_err(|_| OpenError::Stopped)?;
            answer.await.map_err(|_| OpenError::Stopped)?
        })
        .await
        .unwrap_or(Err(OpenError::TimedOut))
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl stainless_local_proxy::Reader for Reader {
    async fn read(&mut self) -> Result<Option<Vec<u8>>, Broken> {
        let chunk = self.chunks.recv().await.ok_or(Broken)?;
        self.wake.notify_one();
        Ok((!chunk.is_empty()).then_some(chunk))
    }
}

impl stainless_local_proxy::Writer for Writer {
    async fn write(&mut self, chunk: &[u8]) -> Result<(), Broken> {
        for part in chunk.chunks(CHUNK) {
            let chunks = self.chunks.as_ref().ok_or(Broken)?;
            chunks.send(part.to_vec()).await.map_err(|_| Broken)?;
            self.wake.notify_one();
        }
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.chunks = None;
        self.wake.notify_one();
    }
}

/// The packets between the TCP stack and WireGuard.
struct Packets {
    received: VecDeque<Vec<u8>>,
    to_send: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct Received(Vec<u8>);
struct ToSend<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl TxToken for ToSend<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, write: F) -> R {
        let mut packet = vec![0; length];
        let result = write(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Packets {
    type RxToken<'a> = Received;
    type TxToken<'a> = ToSend<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Received, ToSend<'_>)> {
        let packet = self.received.pop_front()?;
        Some((Received(packet), ToSend(&mut self.to_send)))
    }
    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<ToSend<'_>> {
        Some(ToSend(&mut self.to_send))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

struct Lookup {
    ipv4: Option<QueryHandle>,
    ipv6: Option<QueryHandle>,
    port: u16,
    reply: oneshot::Sender<Result<Stream, OpenError>>,
}

struct Connection {
    socket: SocketHandle,
    local_port: u16,
    /// Until it is open.
    opening: Option<(oneshot::Sender<Result<Stream, OpenError>>, Stream)>,
    outgoing: mpsc::Receiver<Vec<u8>>,
    unsent: Vec<u8>,
    sent_all: bool,
    incoming: Option<mpsc::Sender<Vec<u8>>>,
}

struct Driver {
    wireguard: Tunn,
    endpoint: Endpoint,
    /// None while there is no network or no address of the server.
    link: Option<UdpSocket>,
    next_attempt: Instant,
    trying_since: Instant,
    /// The first data that the server did not confirm yet.
    unanswered_since: Option<Instant>,
    name_found: bool,
    attempts: usize,
    report: watch::Sender<State>,

    interface: Interface,
    packets: Packets,
    sockets: SocketSet<'static>,
    dns: SocketHandle,
    has_ipv6: bool,
    started: Instant,

    requests: mpsc::Receiver<Open>,
    lookups: Vec<Lookup>,
    connections: Vec<Connection>,
    next_port: u16,
    wake: Arc<Notify>,
    buffer: Vec<u8>,
}

impl Driver {
    fn new(config: Config, requests: mpsc::Receiver<Open>, report: watch::Sender<State>) -> Self {
        let mut random = [0; 14];
        aws_lc_rs::rand::fill(&mut random).expect("the system has random numbers");
        let wireguard = Tunn::new(
            StaticSecret::from(config.private_key.0),
            PublicKey::from(config.public_key),
            config.preshared_key.as_ref().map(|key| key.0),
            Some(config.keepalive),
            u32::from_le_bytes(random[8..12].try_into().unwrap()) >> 8,
            None,
        );
        let mut packets = Packets {
            received: VecDeque::new(),
            to_send: VecDeque::new(),
            mtu: config.mtu,
        };
        let mut settings = smoltcp::iface::Config::new(HardwareAddress::Ip);
        settings.random_seed = u64::from_le_bytes(random[..8].try_into().unwrap());
        let started = Instant::now();
        let mut interface = Interface::new(settings, &mut packets, smoltcp::time::Instant::ZERO);
        interface.update_ip_addrs(|addresses| {
            let own = [Some(IpAddr::V4(config.ipv4)), config.ipv6.map(IpAddr::V6)];
            for address in own.into_iter().flatten() {
                let bits = if address.is_ipv4() { 32 } else { 128 };
                addresses
                    .push(IpCidr::new(address.into(), bits))
                    .expect("there is room for one address of each kind");
            }
        });
        // Everything goes into the tunnel. The gateway is only a formality there.
        let routes = interface.routes_mut();
        routes
            .add_default_ipv4_route(config.ipv4)
            .expect("there is room for a route");
        if let Some(address) = config.ipv6 {
            routes
                .add_default_ipv6_route(address)
                .expect("there is room for a route");
        }
        let servers: Vec<IpAddress> = config.dns.iter().map(|server| (*server).into()).collect();
        let mut sockets = SocketSet::new(vec![]);
        let dns = sockets.add(dns::Socket::new(&servers, vec![]));
        Self {
            wireguard,
            endpoint: config.endpoint.clone(),
            link: None,
            next_attempt: started,
            trying_since: started,
            unanswered_since: None,
            name_found: true,
            attempts: 0,
            report,
            interface,
            packets,
            sockets,
            dns,
            has_ipv6: config.ipv6.is_some(),
            started,
            requests,
            lookups: Vec::new(),
            connections: Vec::new(),
            next_port: u16::from_le_bytes([random[12], random[13]]) | FIRST_LOCAL_PORT,
            wake: Arc::default(),
            buffer: vec![0; MAX_DATAGRAM],
        }
    }

    async fn run(mut self) {
        let wake = self.wake.clone();
        let mut datagram = vec![0; MAX_DATAGRAM];
        let mut requests_open = true;
        loop {
            self.keep_connected().await;
            let wait = self.move_data();
            tokio::select! {
                received = receive(self.link.as_ref(), &mut datagram) => {
                    self.take_datagrams(received, &mut datagram);
                }
                open = self.requests.recv(), if requests_open => match open {
                    Some(open) => self.open(open),
                    None => requests_open = false,
                },
                () = wake.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    fn is_on(&self) -> bool {
        self.wireguard
            .time_since_last_handshake()
            .is_some_and(|age| age < SESSION)
            && self
                .unanswered_since
                .is_none_or(|since| since.elapsed() < NO_ANSWER_AFTER)
    }

    /// Finds the server, starts handshakes and reports the state.
    async fn keep_connected(&mut self) {
        let now = Instant::now();
        let on = self.is_on();
        if on {
            self.trying_since = self.unanswered_since.unwrap_or(now);
            self.attempts = 0;
        } else if now - self.trying_since > START_OVER_AFTER && self.next_attempt <= now {
            self.next_attempt = now + START_OVER_AFTER;
            self.link = None;
        }
        if self.link.is_none() && self.next_attempt <= now {
            self.next_attempt = now + RETRY_AFTER;
            self.connect().await;
        }
        let due = self
            .wireguard
            .time_since_last_handshake()
            .is_none_or(|age| age >= RENEW_AFTER);
        if self.link.is_some() {
            if due {
                // Does nothing while one is under way.
                self.handshake(false);
            }
            self.timers();
        }
        let state = if self.is_on() {
            State::On
        } else if !self.name_found {
            State::ServerNotFound
        } else if self.trying_since.elapsed() >= NO_ANSWER_AFTER {
            State::NoAnswer
        } else {
            State::Connecting
        };
        self.report.send_if_modified(|last| {
            let changed = *last != state;
            *last = state;
            changed
        });
    }

    async fn connect(&mut self) {
        let address = match &self.endpoint {
            Endpoint::Address(address) => Some(*address),
            Endpoint::Name(name, port) => {
                let lookup = tokio::net::lookup_host((name.as_str(), *port));
                match tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await {
                    Ok(Ok(addresses)) => {
                        // This network may not have both kinds, so each attempt takes another.
                        let mut addresses: Vec<_> = addresses.collect();
                        addresses.sort_by_key(SocketAddr::is_ipv6);
                        let next = self.attempts % addresses.len().max(1);
                        self.attempts += 1;
                        addresses.get(next).copied()
                    }
                    _ => None,
                }
            }
        };
        self.name_found = address.is_some();
        let Some(address) = address else { return };
        let any: IpAddr = match address {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let link = async {
            let socket = UdpSocket::bind((any, 0)).await?;
            socket.connect(address).await?;
            // Before that, `try_send` drops everything, also the first handshake.
            socket.writable().await?;
            std::io::Result::Ok(socket)
        };
        // Without a network this fails, and is tried again.
        self.link = link.await.ok();
        self.handshake(true);
    }

    fn handshake(&mut self, again: bool) {
        let result = self
            .wireguard
            .format_handshake_initiation(&mut self.buffer, again);
        if let TunnResult::WriteToNetwork(datagram) = result {
            send(&mut self.link, datagram);
        }
    }

    fn timers(&mut self) {
        match self.wireguard.update_timers(&mut self.buffer) {
            TunnResult::WriteToNetwork(datagram) => send(&mut self.link, datagram),
            TunnResult::Err(WireGuardError::ConnectionExpired) => self.handshake(true),
            _ => {}
        }
    }

    fn take_datagrams(&mut self, first: std::io::Result<usize>, datagram: &mut [u8]) {
        let mut received = first;
        for _ in 0..64 {
            match received {
                Ok(length) => self.decrypt(&datagram[..length]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return,
                // Such as a port that is closed for now, or another network.
                Err(_) => {
                    self.link = None;
                    self.next_attempt = Instant::now() + RETRY_AFTER;
                    return;
                }
            }
            let Some(link) = &self.link else { return };
            received = link.try_recv(datagram);
        }
    }

    fn decrypt(&mut self, datagram: &[u8]) {
        let mut input = datagram;
        loop {
            let result = self.wireguard.decapsulate(None, input, &mut self.buffer);
            if !matches!(result, TunnResult::Err(_)) {
                self.unanswered_since = None;
            }
            match result {
                TunnResult::WriteToNetwork(answer) => send(&mut self.link, answer),
                TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                    self.packets.received.push_back(packet.to_vec());
                    return;
                }
                // Anyone can send datagrams, so a wrong one says nothing about the server.
                TunnResult::Done | TunnResult::Err(_) => return,
            }
            // Asks for what waited for the handshake.
            input = &[];
        }
    }

    fn now(&self) -> smoltcp::time::Instant {
        let elapsed = self.started.elapsed().as_micros();
        smoltcp::time::Instant::from_micros(i64::try_from(elapsed).unwrap_or(i64::MAX))
    }

    /// Returns how long nothing has to happen.
    fn move_data(&mut self) -> Duration {
        self.finish_lookups();
        self.move_connections();
        let now = self.now();
        self.interface
            .poll(now, &mut self.packets, &mut self.sockets);
        // The stack may have read or finished something that the browser waits for.
        self.move_connections();
        while let Some(packet) = self.packets.to_send.pop_front() {
            if let TunnResult::WriteToNetwork(datagram) =
                self.wireguard.encapsulate(&packet, &mut self.buffer)
            {
                send(&mut self.link, datagram);
                self.unanswered_since.get_or_insert_with(Instant::now);
            }
        }
        let now = self.now();
        let delay = self.interface.poll_delay(now, &self.sockets);
        delay.map_or(TICK, |delay| Duration::from(delay).min(TICK))
    }

    fn open(&mut self, open: Open) {
        let Open { host, port, reply } = open;
        if self.connections.len() + self.lookups.len() >= MAX_CONNECTIONS {
            let _ = reply.send(Err(OpenError::TooMany));
            return;
        }
        let literal = host.trim_start_matches('[').trim_end_matches(']').parse();
        if let Ok(address) = literal {
            self.connect_to(address, port, reply);
            return;
        }
        let name = host.trim_end_matches('.');
        if !is_name(name) {
            let _ = reply.send(Err(OpenError::NotFound));
            return;
        }
        let mut query = |kind| {
            let socket = self.sockets.get_mut::<dns::Socket>(self.dns);
            socket
                .start_query(self.interface.context(), name, kind)
                .ok()
        };
        let ipv4 = query(DnsQueryType::A);
        let ipv6 = self.has_ipv6.then(|| query(DnsQueryType::Aaaa)).flatten();
        self.lookups.push(Lookup {
            ipv4,
            ipv6,
            port,
            reply,
        });
    }

    fn finish_lookups(&mut self) {
        for mut lookup in std::mem::take(&mut self.lookups) {
            let socket = self.sockets.get_mut::<dns::Socket>(self.dns);
            // IPv4 is preferred, because every VPN carries it.
            let mut answer = Err(OpenError::NotFound);
            for query in [&mut lookup.ipv4, &mut lookup.ipv6] {
                let Some(handle) = *query else { continue };
                match socket.get_query_result(handle) {
                    Err(GetQueryResultError::Pending) => {
                        answer = Err(OpenError::TimedOut);
                        break;
                    }
                    Err(GetQueryResultError::Failed) => *query = None,
                    Ok(addresses) => {
                        *query = None;
                        if let Some(address) = addresses.first() {
                            answer = Ok(IpAddr::from(*address));
                            break;
                        }
                    }
                }
            }
            if answer == Err(OpenError::TimedOut) && !lookup.reply.is_closed() {
                self.lookups.push(lookup);
                continue;
            }
            for query in [lookup.ipv4, lookup.ipv6].into_iter().flatten() {
                socket.cancel_query(query);
            }
            match answer {
                Ok(address) => self.connect_to(address, lookup.port, lookup.reply),
                Err(error) => {
                    let _ = lookup.reply.send(Err(error));
                }
            }
        }
    }

    fn connect_to(
        &mut self,
        address: IpAddr,
        port: u16,
        reply: oneshot::Sender<Result<Stream, OpenError>>,
    ) {
        if address.is_ipv6() && !self.has_ipv6 {
            let _ = reply.send(Err(OpenError::NoRoute));
            return;
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; RECEIVE_BUFFER]),
            tcp::SocketBuffer::new(vec![0; SEND_BUFFER]),
        );
        socket.set_nagle_enabled(false);
        socket.set_congestion_control(CongestionControl::Cubic);
        socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(90)));
        let local_port = self.free_port();
        let remote = (IpAddress::from(address), port);
        if socket
            .connect(self.interface.context(), remote, local_port)
            .is_err()
        {
            let _ = reply.send(Err(OpenError::NoRoute));
            return;
        }
        let (outgoing_sender, outgoing) = mpsc::channel(QUEUED_CHUNKS);
        let (incoming, incoming_receiver) = mpsc::channel(QUEUED_CHUNKS);
        let stream = Stream {
            reader: Reader {
                chunks: incoming_receiver,
                wake: self.wake.clone(),
            },
            writer: Writer {
                chunks: Some(outgoing_sender),
                wake: self.wake.clone(),
            },
        };
        self.connections.push(Connection {
            socket: self.sockets.add(socket),
            local_port,
            opening: Some((reply, stream)),
            outgoing,
            unsent: Vec::new(),
            sent_all: false,
            incoming: Some(incoming),
        });
    }

    fn free_port(&mut self) -> u16 {
        loop {
            self.next_port = self.next_port.checked_add(1).unwrap_or(FIRST_LOCAL_PORT);
            let port = self.next_port;
            // There are far fewer connections than ports.
            if self
                .connections
                .iter()
                .all(|other| other.local_port != port)
            {
                return port;
            }
        }
    }

    fn move_connections(&mut self) {
        let sockets = &mut self.sockets;
        self.connections.retain_mut(|connection| {
            let socket = sockets.get_mut::<tcp::Socket>(connection.socket);
            let keep = connection.advance(socket);
            if !keep {
                // Tells the other side at once if it still counts on the connection.
                socket.abort();
            }
            keep
        });
        // The stack still has to send what `abort` caused, so these go one round later.
        let connections = &self.connections;
        let ended: Vec<_> = sockets
            .iter()
            .filter_map(|(handle, socket)| {
                let smoltcp::socket::Socket::Tcp(socket) = socket else {
                    return None;
                };
                let known = connections.iter().any(|other| other.socket == handle);
                let told = socket.remote_endpoint().is_none();
                (!known && told).then_some(handle)
            })
            .collect();
        for handle in ended {
            sockets.remove(handle);
        }
    }
}

impl Connection {
    /// Moves what can be moved without waiting. Returns whether there is more to come.
    fn advance(&mut self, socket: &mut tcp::Socket) -> bool {
        if let Some((reply, stream)) = self.opening.take() {
            if reply.is_closed() {
                return false;
            }
            if !socket.is_active() {
                let _ = reply.send(Err(OpenError::Refused));
                return false;
            }
            if !socket.may_send() {
                self.opening = Some((reply, stream));
                return true;
            }
            if reply.send(Ok(stream)).is_err() {
                return false;
            }
        }
        self.send(socket);
        self.receive(socket)
    }

    fn send(&mut self, socket: &mut tcp::Socket) {
        while !self.sent_all && socket.can_send() {
            if self.unsent.is_empty() {
                match self.outgoing.try_recv() {
                    Ok(chunk) => self.unsent = chunk,
                    Err(mpsc::error::TryRecvError::Empty) => return,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.sent_all = true;
                        socket.close();
                        return;
                    }
                }
            }
            let sent = socket.send_slice(&self.unsent).unwrap_or(0);
            self.unsent.drain(..sent);
        }
    }

    fn receive(&mut self, socket: &mut tcp::Socket) -> bool {
        while let Some(incoming) = &self.incoming {
            let place = match incoming.try_reserve() {
                Ok(place) => place,
                Err(mpsc::error::TrySendError::Full(())) => return true,
                // Nobody reads any more.
                Err(mpsc::error::TrySendError::Closed(())) => return false,
            };
            let chunk = socket.recv(|data| {
                let length = data.len().min(CHUNK);
                (length, data[..length].to_vec())
            });
            match chunk {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => place.send(chunk),
                Err(RecvError::Finished) => {
                    // The mark of a complete end.
                    place.send(Vec::new());
                    self.incoming = None;
                }
                Err(RecvError::InvalidState) => return false,
            }
        }
        // The other side has everything once the socket has gone through its last states.
        self.incoming.is_some() || !self.sent_all || socket.is_active()
    }
}

/// Never returns without a link.
async fn receive(link: Option<&UdpSocket>, datagram: &mut [u8]) -> std::io::Result<usize> {
    match link {
        Some(link) => link.recv(datagram).await,
        None => std::future::pending().await,
    }
}

/// A datagram may get lost anyway, so a full queue only drops it.
fn send(link: &mut Option<UdpSocket>, datagram: &[u8]) {
    if let Some(socket) = link
        && let Err(error) = socket.try_send(datagram)
        && error.kind() != std::io::ErrorKind::WouldBlock
    {
        *link = None;
    }
}
