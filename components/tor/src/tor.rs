//! Connections through a Tor on this computer.

use crate::socks::{self, Error};
use stainless_local_proxy::{Broken, Destination, Failure, Network, Stream};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Join, join};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinHandle;

/// Building a circuit, above all to an onion service, can take long.
const OPEN_TIMEOUT: Duration = Duration::from_secs(120);
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const CHECK_EVERY: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 512;
const CHUNK: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    Checking,
    /// Tor answers. Whether it reaches its network is not known.
    On,
    NoAnswer,
    /// Something else listens there, or a Tor that would not keep sites apart.
    NotTor,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum OpenError {
    #[error("Tor does not run")]
    NoAnswer,
    #[error("What runs at the address of Tor is not Tor")]
    NotTor,
    #[error("Tor does not connect to this computer or to your own network")]
    Nearby,
    #[error("Tor did not reach the site")]
    Failed,
    #[error("The site refused the connection")]
    Refused,
    #[error("Tor or the site did not answer in time")]
    TimedOut,
}

type ReadSide = Box<dyn AsyncRead + Send + Unpin>;
type WriteSide = Box<dyn AsyncWrite + Send + Unpin>;

/// Where Tor takes SOCKS connections. They are not encrypted, so it has to be on this computer.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Address {
    Port(SocketAddr),
    Socket(PathBuf),
}

impl Address {
    async fn connect(&self) -> std::io::Result<Join<ReadSide, WriteSide>> {
        Ok(match self {
            Self::Port(address) => {
                let tor = TcpStream::connect(address).await?;
                let _ = tor.set_nodelay(true);
                let (reader, writer) = tor.into_split();
                join(Box::new(reader), Box::new(writer))
            }
            Self::Socket(path) => {
                let (reader, writer) = UnixStream::connect(path).await?.into_split();
                join(Box::new(reader), Box::new(writer))
            }
        })
    }
}

/// Stops checking when dropped.
pub struct Tor {
    address: Address,
    /// New for each start, so that no circuit is shared with an earlier one or another program.
    session: String,
    places: Arc<Semaphore>,
    state: watch::Receiver<State>,
    check: Arc<Notify>,
    task: JoinHandle<()>,
}

impl Tor {
    /// Has to be called inside a Tokio runtime.
    pub fn new(address: Address) -> Self {
        let (report, state) = watch::channel(State::Checking);
        let check = Arc::new(Notify::new());
        let again = check.clone();
        let checked = address.clone();
        // A program that Stainless started needs no proof that it is Tor.
        let own = matches!(address, Address::Socket(_));
        let task = tokio::spawn(async move {
            loop {
                let known = own || *report.borrow() == State::On;
                report.send_replace(check_once(&checked, known).await);
                let _ = tokio::time::timeout(CHECK_EVERY, again.notified()).await;
            }
        });
        Self {
            address,
            session: random_label(),
            places: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            state,
            check,
            task,
        }
    }

    pub fn state(&self) -> watch::Receiver<State> {
        self.state.clone()
    }

    /// Connections with different labels never share a circuit. One without a label shares with no
    /// other.
    pub async fn open(
        &self,
        host: &str,
        port: u16,
        label: Option<&str>,
    ) -> Result<Connection, OpenError> {
        if is_nearby(host) {
            return Err(OpenError::Nearby);
        }
        tokio::time::timeout(OPEN_TIMEOUT, self.connect(host, port, label))
            .await
            .unwrap_or(Err(OpenError::TimedOut))
    }

    async fn connect(
        &self,
        host: &str,
        port: u16,
        label: Option<&str>,
    ) -> Result<Connection, OpenError> {
        let mut state = self.state.clone();
        let state = *state
            .wait_for(|state| *state != State::Checking)
            .await
            .map_err(|_| OpenError::NoAnswer)?;
        match state {
            State::On => {}
            State::NotTor => return Err(OpenError::NotTor),
            State::NoAnswer | State::Checking => return Err(OpenError::NoAnswer),
        }
        let place = self.places.clone().acquire_owned().await;
        let place = Arc::new(place.map_err(|_| OpenError::NoAnswer)?);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let label = label.map_or_else(random_label, str::to_owned);
        let isolation = format!("{}-{label}", self.session);
        let connected = async {
            let mut tor = self.address.connect().await?;
            socks::connect(&mut tor, &isolation, host, port).await?;
            Ok(tor)
        };
        let tor = connected.await.map_err(|error| {
            if matches!(error, Error::Gone | Error::NotTor) {
                self.check.notify_one();
            }
            match error {
                Error::Gone => OpenError::NoAnswer,
                Error::NotTor => OpenError::NotTor,
                Error::Refused(5) => OpenError::Refused,
                Error::Refused(6) => OpenError::TimedOut,
                Error::Refused(_) => OpenError::Failed,
            }
        })?;
        let (reader, writer) = tor.into_inner();
        Ok(Stream {
            reader: Reader(reader, place.clone()),
            writer: Writer(writer, place),
        })
    }
}

impl Drop for Tor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Network for Tor {
    const NAME: &str = "Tor";
    type Reader = Reader;
    type Writer = Writer;

    async fn open(&self, to: &Destination) -> Result<Connection, Failure> {
        Self::open(self, &to.host, to.port, to.label.as_deref())
            .await
            .map_err(|error| {
                let reason = error.to_string();
                match error {
                    OpenError::TimedOut => Failure::TimedOut(reason),
                    OpenError::NoAnswer | OpenError::NotTor => Failure::Unavailable(reason),
                    OpenError::Nearby | OpenError::Failed | OpenError::Refused => {
                        Failure::Failed(reason)
                    }
                }
            })
    }
}

pub type Connection = Stream<Reader, Writer>;
type Place = Arc<tokio::sync::OwnedSemaphorePermit>;

pub struct Reader(ReadSide, #[expect(dead_code)] Place);
pub struct Writer(WriteSide, #[expect(dead_code)] Place);

impl stainless_local_proxy::Reader for Reader {
    async fn read(&mut self) -> Result<Option<Vec<u8>>, Broken> {
        let mut chunk = Vec::with_capacity(CHUNK);
        let read = self.0.read_buf(&mut chunk).await.map_err(|_| Broken)?;
        Ok((read > 0).then_some(chunk))
    }
}

impl stainless_local_proxy::Writer for Writer {
    async fn write(&mut self, chunk: &[u8]) -> Result<(), Broken> {
        self.0.write_all(chunk).await.map_err(|_| Broken)
    }
}

/// `known` if it was Tor the last time.
async fn check_once(address: &Address, known: bool) -> State {
    let check = async {
        let mut tor = address.connect().await?;
        if known {
            socks::log_in(&mut tor, socks::CHECK).await
        } else {
            socks::check(&mut tor).await
        }
    };
    match tokio::time::timeout(CHECK_TIMEOUT, check).await {
        Ok(Ok(())) => State::On,
        Ok(Err(Error::Gone)) | Err(_) => State::NoAnswer,
        Ok(Err(_)) => State::NotTor,
    }
}

fn random_label() -> String {
    let mut random = [0; 16];
    aws_lc_rs::rand::fill(&mut random).expect("the system has random numbers");
    random.iter().fold(String::new(), |mut label, byte| {
        let _ = write!(label, "{byte:02x}");
        label
    })
}

/// This computer and the user's own network. A page could learn there who the user is. Tor refuses
/// these addresses too, but one that the user set up may be told not to.
fn is_nearby(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let address = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    if let Ok(address) = address.unwrap_or(&host).parse::<IpAddr>() {
        return match address.to_canonical() {
            IpAddr::V4(address) => {
                let [first, second, ..] = address.octets();
                address.is_private()
                    || address.is_loopback()
                    || address.is_link_local()
                    || address.is_broadcast()
                    || address.is_multicast()
                    || first == 0
                    || (first == 100 && (64..128).contains(&second))
            }
            // Only these are given out for the internet.
            IpAddr::V6(address) => !is_public(address),
        };
    }
    // A name without a dot is one of the own network.
    !host.contains('.')
        || ["localhost", "local", "internal", "home.arpa"]
            .iter()
            .any(|own| {
                host.strip_suffix(own)
                    .is_some_and(|before| before.ends_with('.'))
            })
}

fn is_public(address: Ipv6Addr) -> bool {
    address.segments()[0] & 0xe000 == 0x2000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_what_is_nearby() {
        for host in [
            "localhost",
            "LOCALHOST.",
            "a.localhost",
            "printer",
            "printer.local",
            "router.home.arpa",
            "db.internal",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "[::1]",
            "::1",
            "[fe80::1]",
            "[fd00::1]",
            "[::ffff:192.168.1.1]",
            "",
        ] {
            assert!(is_nearby(host), "{host}");
        }
        for host in [
            "site.example",
            "synthetic.onion",
            "notlocalhost.example",
            "mylocal.example",
            "203.0.113.1",
            "100.128.0.1",
            "[2001:db8::1]",
        ] {
            assert!(!is_nearby(host), "{host}");
        }
    }
}
