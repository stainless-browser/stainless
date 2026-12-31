//! Stands in for Tor in tests: the SOCKS server of one, without a network behind it. It connects
//! the names it knows to servers on this computer and remembers everything it was asked.

use std::collections::HashMap;
use std::io::{Read, Result, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const NO_PASSWORD: u8 = 0;
const PASSWORD: u8 = 2;
const RESOLVE: u8 = 0xf0;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Kind {
    Tor,
    /// Takes passwords, but cannot look up names.
    OtherSocks,
    /// Would not keep sites apart.
    WithoutPasswords,
    /// Accepts connections and says nothing.
    Silent,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Asked {
    /// A name and a port. An address in place of a name means that something else looked it up.
    pub to: String,
    /// User name and password, which keep circuits apart.
    pub login: Option<(String, String)>,
}

pub struct Server {
    pub address: SocketAddr,
    stopping: Arc<AtomicBool>,
    asked: Arc<Mutex<Vec<Asked>>>,
    checks: Arc<AtomicUsize>,
}

impl Server {
    /// `sites` are names with their ports, such as `synthetic.onion:80`.
    pub fn start(kind: Kind, sites: &[(&str, SocketAddr)]) -> Result<Self> {
        Self::start_at("127.0.0.1:0", kind, sites)
    }

    pub fn start_at(address: &str, kind: Kind, sites: &[(&str, SocketAddr)]) -> Result<Self> {
        let listener = TcpListener::bind(address)?;
        let server = Self {
            address: listener.local_addr()?,
            stopping: Arc::default(),
            asked: Arc::default(),
            checks: Arc::default(),
        };
        let sites: Arc<HashMap<String, SocketAddr>> = Arc::new(
            sites
                .iter()
                .map(|(name, address)| ((*name).to_owned(), *address))
                .collect(),
        );
        let (stopping, asked) = (server.stopping.clone(), server.asked.clone());
        let checks = server.checks.clone();
        std::thread::spawn(move || {
            for connection in listener.incoming() {
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                let (asked, sites, checks) = (asked.clone(), sites.clone(), checks.clone());
                std::thread::spawn(move || {
                    let served =
                        connection.and_then(|client| serve(client, kind, &sites, &asked, &checks));
                    if let Err(error) = served {
                        eprintln!("The synthetic Tor ended a connection: {error}");
                    }
                });
            }
        });
        Ok(server)
    }

    /// Everything so far, without the checks whether this is Tor.
    pub fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// How often it was asked for the kind of lookup that Tor warns about in its log.
    pub fn checks(&self) -> usize {
        self.checks.load(Ordering::Acquire)
    }

    /// Returns once nothing listens at the address any more. Open connections stay.
    pub fn stop(&self) -> Result<()> {
        self.stopping.store(true, Ordering::Release);
        for _ in 0..100 {
            if TcpStream::connect_timeout(&self.address, Duration::from_secs(1)).is_err() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(std::io::Error::other("the synthetic Tor did not stop"))
    }
}

fn serve(
    mut client: TcpStream,
    kind: Kind,
    sites: &HashMap<String, SocketAddr>,
    asked: &Mutex<Vec<Asked>>,
    checks: &AtomicUsize,
) -> Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    if kind == Kind::Silent {
        return client.read_to_end(&mut Vec::new()).map(drop);
    }
    let [_, count] = read(&mut client)?;
    let methods = read_long(&mut client, count)?;
    let login = if kind != Kind::WithoutPasswords && methods.contains(&PASSWORD) {
        client.write_all(&[5, PASSWORD])?;
        let [_, length] = read(&mut client)?;
        let user = read_text(&mut client, length)?;
        let [length] = read(&mut client)?;
        let password = read_text(&mut client, length)?;
        client.write_all(&[1, 0])?;
        Some((user, password))
    } else if methods.contains(&NO_PASSWORD) {
        client.write_all(&[5, NO_PASSWORD])?;
        None
    } else {
        return client.write_all(&[5, 0xff]);
    };

    let [_, command, _, address] = read(&mut client)?;
    let host = match address {
        1 => std::net::Ipv4Addr::from(read::<4>(&mut client)?).to_string(),
        4 => std::net::Ipv6Addr::from(read::<16>(&mut client)?).to_string(),
        _ => {
            let [length] = read(&mut client)?;
            read_text(&mut client, length)?
        }
    };
    let port = u16::from_be_bytes(read(&mut client)?);
    if command == RESOLVE && kind == Kind::Tor {
        checks.fetch_add(1, Ordering::AcqRel);
        // Gives an address back, and knows no names.
        return match host.parse::<std::net::Ipv4Addr>() {
            Ok(address) => {
                let [a, b, c, d] = address.octets();
                client.write_all(&[5, 0, 0, 1, a, b, c, d, 0, 0])
            }
            Err(_) => refuse(&mut client, 4),
        };
    }
    if command != 1 {
        return refuse(&mut client, 7);
    }
    let to = format!("{host}:{port}");
    let site = sites.get(&to).copied();
    asked.lock().unwrap().push(Asked { to, login });
    let Some(site) = site else {
        return refuse(&mut client, 4);
    };
    let Ok(mut server) = TcpStream::connect(site) else {
        return refuse(&mut client, 5);
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    client.set_read_timeout(None)?;
    let (mut from, mut to) = (client.try_clone()?, server.try_clone()?);
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    std::io::copy(&mut server, &mut client)?;
    client.shutdown(Shutdown::Write)
}

fn refuse(client: &mut TcpStream, code: u8) -> Result<()> {
    client.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}

fn read<const N: usize>(client: &mut TcpStream) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    client.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_long(client: &mut TcpStream, length: u8) -> Result<Vec<u8>> {
    let mut bytes = vec![0; length.into()];
    client.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_text(client: &mut TcpStream, length: u8) -> Result<String> {
    Ok(String::from_utf8_lossy(&read_long(client, length)?).into_owned())
}
