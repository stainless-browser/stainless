//! SOCKS5 as Tor speaks it: <https://spec.torproject.org/socks-extensions.html>.

use std::net::{IpAddr, Ipv4Addr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: u8 = 5;
const WITH_PASSWORD: u8 = 2;
const PASSWORD_VERSION: u8 = 1;
/// Tells Tor that the password is only there to keep circuits apart. Older versions take it for a
/// user name, which has the same effect.
const ISOLATION: &[u8] = b"<torS0X>0";
/// Names the circuit of requests that need none.
pub(crate) const CHECK: &str = "check";
const CONNECT: u8 = 1;
/// Tor's own. Other SOCKS servers do not know it.
const RESOLVE: u8 = 0xf0;
/// Reserved for documentation, so it is nobody's.
const ANY_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Error {
    /// Nothing answers at the address, or it stopped in the middle.
    Gone,
    /// It is something else, or a Tor that does not keep sites apart.
    NotTor,
    /// The code of the answer.
    Refused(u8),
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Gone
    }
}

/// Connections with different `isolation` never share a circuit.
pub(crate) async fn connect(
    tor: &mut (impl AsyncRead + AsyncWrite + Unpin),
    isolation: &str,
    host: &str,
    port: u16,
) -> Result<(), Error> {
    open(tor, ISOLATION, isolation.as_bytes(), host, port).await
}

pub(crate) async fn open(
    server: &mut (impl AsyncRead + AsyncWrite + Unpin),
    user: &[u8],
    password: &[u8],
    host: &str,
    port: u16,
) -> Result<(), Error> {
    log_in_as(server, user, password).await?;
    ask(server, CONNECT, host, port).await.map(drop)
}

/// Whether this is Tor: it can look up names, and gives an address back unchanged. It needs no
/// connection to the Tor network for that. Tor warns about it in its log, as an address can mean that
/// the name was looked up elsewhere, so this is not for asking again and again.
pub(crate) async fn check(tor: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<(), Error> {
    log_in(tor, CHECK).await?;
    match ask(tor, RESOLVE, &ANY_ADDRESS.to_string(), 0).await {
        Ok(Some(address)) if address == ANY_ADDRESS => Ok(()),
        Err(Error::Gone) => Err(Error::Gone),
        _ => Err(Error::NotTor),
    }
}

/// A server that wants no password would not keep sites apart either.
pub(crate) async fn log_in(
    tor: &mut (impl AsyncRead + AsyncWrite + Unpin),
    isolation: &str,
) -> Result<(), Error> {
    log_in_as(tor, ISOLATION, isolation.as_bytes()).await
}

async fn log_in_as(
    tor: &mut (impl AsyncRead + AsyncWrite + Unpin),
    user: &[u8],
    password: &[u8],
) -> Result<(), Error> {
    tor.write_all(&[VERSION, 1, WITH_PASSWORD]).await?;
    let mut answer = [0; 2];
    tor.read_exact(&mut answer).await?;
    if answer != [VERSION, WITH_PASSWORD] {
        return Err(Error::NotTor);
    }
    let mut request = vec![PASSWORD_VERSION];
    for part in [user, password] {
        request.push(u8::try_from(part.len()).map_err(|_| Error::NotTor)?);
        request.extend_from_slice(part);
    }
    tor.write_all(&request).await?;
    tor.read_exact(&mut answer).await?;
    (answer == [PASSWORD_VERSION, 0])
        .then_some(())
        .ok_or(Error::NotTor)
}

/// Returns the IPv4 address in the answer, if it has one.
async fn ask(
    tor: &mut (impl AsyncRead + AsyncWrite + Unpin),
    command: u8,
    host: &str,
    port: u16,
) -> Result<Option<Ipv4Addr>, Error> {
    let mut request = vec![VERSION, command, 0];
    match host.parse() {
        Ok(IpAddr::V4(address)) => {
            request.push(1);
            request.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            request.push(4);
            request.extend_from_slice(&address.octets());
        }
        Err(_) => {
            // The general failure of SOCKS.
            let length = u8::try_from(host.len()).map_err(|_| Error::Refused(1))?;
            request.extend_from_slice(&[3, length]);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    tor.write_all(&request).await?;

    let mut head = [0; 4];
    tor.read_exact(&mut head).await?;
    let [version, code, _, kind] = head;
    if version != VERSION {
        return Err(Error::NotTor);
    }
    if code != 0 {
        return Err(Error::Refused(code));
    }
    let length = match kind {
        1 => 4,
        4 => 16,
        3 => tor.read_u8().await?.into(),
        _ => return Err(Error::NotTor),
    };
    let mut rest = vec![0; length + 2];
    tor.read_exact(&mut rest).await?;
    Ok((kind == 1).then(|| Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3])))
}
