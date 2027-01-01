//! Asks the Tor Project for bridges, as Tor Browser does. The Tor Project's own program hides the
//! request: a network sees a connection to a large content network. Whoever runs that network sees
//! this computer's address, but not the request.
//! <https://gitlab.torproject.org/tpo/anti-censorship/rdsys/-/blob/main/doc/moat.md>

use crate::bridges::{MAX_BRIDGES, TRANSPORT_PROGRAM, access};
use crate::{Address, sandbox, socks};
use anyhow::{Context, Result, bail, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::header::{CONTENT_TYPE, HOST};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader};
use tokio::net::TcpStream;
use tokio::process::ChildStdout;
use tokio_rustls::TlsConnector;

/// The first argument of the helper when it is to become the program that hides the request.
pub const BECOME: &str = "--become-transport";
const SERVICE: &str = "bridges.torproject.org";
/// `extensions.torlauncher.bridgedb_targets` of Tor Browser 16.0, checked on 1 January 2027. Check it
/// again with each new version of Tor.
const TARGETS: &str = "https://1723079976.rsc.cdn77.org|cdn.zk.mk+www.cdn77.com";
const TRANSPORT: &str = "meek_lite";
const KINDS: [&str; 3] = ["obfs4", "snowflake", "webtunnel"];
/// All of it fits in one line for the browser.
const MAX_ANSWER: usize = 48 * 1024;
const MAX_START: u64 = 16 * 1024;
const UNKNOWN_COUNTRY: u16 = 406;
const NOTHING_FITS: u16 = 404;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// The Tor Project's program, next to the one of Tor.
    program: PathBuf,
    /// Two letters. Without it, the service goes by the address of this computer.
    country: Option<String>,
}

/// Has no `Debug`, because bridges are secrets.
#[derive(Serialize)]
pub struct Suggestion {
    kind: String,
    /// Everyone gets these.
    public: bool,
    bridges: Vec<String>,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Answer {
    Bridges {
        /// Whether the service knows that Tor is blocked in the country.
        needed: bool,
        /// The best one comes first.
        suggestions: Vec<Suggestion>,
    },
    UnknownCountry,
}

#[derive(Deserialize)]
struct Reply {
    #[serde(default)]
    errors: Vec<Problem>,
    #[serde(default)]
    settings: Vec<Setting>,
}

#[derive(Deserialize)]
struct Problem {
    code: u16,
}

#[derive(Deserialize)]
struct Setting {
    bridges: Offer,
}

#[derive(Deserialize)]
struct Offer {
    #[serde(rename = "type")]
    kind: String,
    source: String,
    #[serde(default)]
    bridge_strings: Vec<String>,
}

/// The process gets a sandbox in which it can reach only what hides the request.
pub async fn ask(ask: &Ask) -> Result<Answer> {
    if let Some(country) = &ask.country {
        ensure!(
            country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_lowercase()),
            "The country has to be two letters"
        );
    }
    let transport = Transport::start(&ask.program).await?;
    sandbox::enter(&Address::Port(transport.address)).context("The sandbox did not start")?;
    let mut stream = TcpStream::connect(transport.address)
        .await
        .context("What hides the request does not answer")?;
    socks::open(
        &mut stream,
        format!("targets={TARGETS}").as_bytes(),
        // None, which SOCKS cannot say.
        b"\0",
        SERVICE,
        443,
    )
    .await
    .map_err(|_| anyhow::anyhow!("What hides the request did not take it"))?;
    // Not those of this Mac, where someone may have added one that reads the request.
    let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    converse(stream, roots, ask.country.as_deref()).await
}

async fn converse(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    roots: RootCertStore,
    country: Option<&str>,
) -> Result<Answer> {
    let tls = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from(SERVICE)?, stream)
        .await
        .context("There is no safe connection to the service")?;
    let (mut service, connection) = http1::handshake(TokioIo::new(stream)).await?;
    let connection = tokio::spawn(connection);
    let answer = suggestions(&mut service, country).await;
    connection.abort();
    answer
}

async fn suggestions(
    service: &mut SendRequest<Full<Bytes>>,
    country: Option<&str>,
) -> Result<Answer> {
    let mut body = json!({"transports": KINDS});
    if let Some(country) = country {
        body["country"] = country.into();
    }
    let reply = post(service, "settings", &body).await?;
    match reply.errors.first().map(|problem| problem.code) {
        None | Some(NOTHING_FITS) => {}
        Some(UNKNOWN_COUNTRY) => return Ok(Answer::UnknownCountry),
        Some(code) => bail!("The service refused the request: {code}"),
    }
    let needed = !reply.settings.is_empty() || !reply.errors.is_empty();
    let mut suggestions = usable(reply.settings);
    if suggestions.is_empty() {
        // The network here can block Tor even if the country does not.
        let reply = post(service, "defaults", &json!({"transports": KINDS})).await?;
        suggestions = usable(reply.settings);
    }
    ensure!(!suggestions.is_empty(), "The service has no usable bridge");
    Ok(Answer::Bridges {
        needed,
        suggestions,
    })
}

async fn post(
    service: &mut SendRequest<Full<Bytes>>,
    what: &str,
    body: &serde_json::Value,
) -> Result<Reply> {
    let request = hyper::Request::post(format!("/moat/circumvention/{what}"))
        .header(HOST, SERVICE)
        .header(CONTENT_TYPE, "application/vnd.api+json")
        .body(Full::from(body.to_string()))?;
    service.ready().await?;
    let response = service
        .send_request(request)
        .await
        .context("The service did not answer")?;
    ensure!(
        response.status().is_success(),
        "The service answered with {}",
        response.status()
    );
    let body = Limited::new(response.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("The answer of the service is not complete or too long"))?;
    // The reason could quote a bridge.
    serde_json::from_slice(&body.to_bytes())
        .map_err(|_| anyhow::anyhow!("The answer of the service cannot be read"))
}

fn usable(settings: Vec<Setting>) -> Vec<Suggestion> {
    settings
        .into_iter()
        .filter_map(|Setting { bridges: offer }| {
            let mut bridges = offer.bridge_strings;
            bridges.retain(|line| access(line).is_some());
            bridges.truncate(MAX_BRIDGES);
            (KINDS.contains(&offer.kind.as_str()) && !bridges.is_empty()).then_some(Suggestion {
                kind: offer.kind,
                public: offer.source == "builtin",
                bridges,
            })
        })
        .collect()
}

/// Ends when this is dropped, and also when this process is killed, because its input closes.
struct Transport {
    child: Child,
    address: SocketAddr,
    /// The program would end if it wrote more and nobody could read it.
    output: ChildStdout,
    _state: TempDir,
}

impl Drop for Transport {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Transport {
    async fn start(program: &Path) -> Result<Self> {
        ensure!(
            program.is_absolute(),
            "The path of the program is not complete"
        );
        // The sandbox compares real paths.
        let program = program
            .canonicalize()
            .context("The program that hides the request is missing")?;
        ensure!(
            program
                .file_name()
                .is_some_and(|name| name == TRANSPORT_PROGRAM),
            "This is another program"
        );
        let state = tempfile::Builder::new()
            .prefix("stainless-tor-")
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let mut child = Command::new(std::env::current_exe()?)
            .arg(BECOME)
            .args([program.as_path(), state.path()])
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("The program that hides the request did not start")?;
        let output = child.stdout.take().context("It has no output")?;
        let mut transport = Self {
            child,
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            output: ChildStdout::from_std(output)?,
            _state: state,
        };
        transport.address = address(&mut transport.output).await?;
        Ok(transport)
    }
}

/// From what the program writes at its start: <https://spec.torproject.org/pt-spec/ipc.html>.
async fn address(output: impl AsyncRead + Unpin) -> Result<SocketAddr> {
    let mut lines = BufReader::new(output.take(MAX_START)).lines();
    while let Some(line) = lines.next_line().await? {
        let words: Vec<_> = line.split(' ').collect();
        if let ["CMETHOD", TRANSPORT, "socks5", address] = words[..] {
            let address: SocketAddr = address.parse()?;
            ensure!(address.ip().is_loopback(), "It listens to other computers");
            return Ok(address);
        }
    }
    bail!("The program that hides the request ended right after its start")
}

/// Does not return, except with the reason why it could not.
pub fn become_transport(arguments: &[OsString]) -> anyhow::Error {
    let [program, state] = arguments else {
        return anyhow::anyhow!("The program needs two paths");
    };
    let [program, state] = [program, state].map(Path::new);
    if let Err(error) = sandbox::enter_for_transport(program, state) {
        return anyhow::Error::new(error).context("The sandbox did not start");
    }
    let error = Command::new(program)
        .env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_CLIENT_TRANSPORTS", TRANSPORT)
        .env("TOR_PT_STATE_LOCATION", state)
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .exec();
    anyhow::Error::new(error).context("The program that hides the request did not start")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use serde_json::Value;
    use tokio::io::AsyncWriteExt;

    const PRINT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    fn line(kind: &str) -> String {
        format!("{kind} 192.0.2.1:443 {PRINT} cert=synthetic")
    }

    fn setting(kind: &str, source: &str, lines: &[String]) -> Value {
        json!({"bridges": {"type": kind, "source": source, "bridge_strings": lines}})
    }

    /// Asks a server that gives these answers, one after the other, and returns what it was asked.
    async fn asked(
        name: &str,
        country: Option<&str>,
        answers: Vec<String>,
    ) -> (Result<Answer>, Vec<String>) {
        let key = rcgen::generate_simple_self_signed([name.to_owned()]).unwrap();
        let certificate = key.cert.der().clone();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate],
            PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let serve = async {
            let mut requests = Vec::new();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
            let Ok(mut stream) = acceptor.accept(server).await else {
                return requests;
            };
            for answer in answers {
                let mut request = Vec::new();
                while !request.ends_with(b"}") {
                    if stream.read_buf(&mut request).await.unwrap_or(0) == 0 {
                        return requests;
                    }
                }
                requests.push(String::from_utf8(request).unwrap());
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    answer.len()
                );
                if stream.write_all((head + &answer).as_bytes()).await.is_err() {
                    return requests;
                }
            }
            requests
        };
        tokio::join!(converse(client, roots, country), serve)
    }

    fn shown(answer: Result<Answer>) -> Value {
        serde_json::to_value(answer.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn takes_what_the_service_suggests() {
        let settings = json!({"country": "xx", "settings": [
            setting("meek", "builtin", &[line("meek_lite")]),
            setting("obfs4", "bridgedb", &[line("obfs4"), "obfs4 wrong\nControlPort 1".into()]),
            setting("webtunnel", "bridgedb", &["none".into()]),
            setting("snowflake", "builtin", &[line("snowflake")]),
        ]});
        let (answer, requests) = asked(SERVICE, Some("xx"), vec![settings.to_string()]).await;
        assert_eq!(
            shown(answer),
            json!({"event": "bridges", "needed": true, "suggestions": [
                {"kind": "obfs4", "public": false, "bridges": [line("obfs4")]},
                {"kind": "snowflake", "public": true, "bridges": [line("snowflake")]},
            ]})
        );
        let (head, body) = requests[0].split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /moat/circumvention/settings HTTP/1.1\r\n"));
        assert!(!head.to_lowercase().contains("user-agent"), "{head}");
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            json!({"country": "xx", "transports": KINDS})
        );
    }

    #[tokio::test]
    async fn asks_for_the_usual_ones_where_tor_is_not_blocked() {
        let defaults = json!({"settings": [setting("obfs4", "builtin", &[line("obfs4")])]});
        for (first, needed) in [
            (json!({"settings": [], "country": "xx"}), false),
            (json!({"errors": [{"code": 404, "detail": "none"}]}), true),
        ] {
            let answers = vec![first.to_string(), defaults.to_string()];
            let (answer, requests) = asked(SERVICE, None, answers).await;
            let answer = shown(answer);
            assert_eq!(answer["needed"], needed);
            assert_eq!(answer["suggestions"][0]["public"], true);
            assert!(!requests[0].contains("country"));
            assert!(requests[1].starts_with("POST /moat/circumvention/defaults "));
        }
    }

    #[tokio::test]
    async fn says_what_went_wrong_without_naming_a_bridge() {
        let unknown = json!({"errors": [{"code": 406, "detail": "unknown"}]}).to_string();
        let (answer, _) = asked(SERVICE, None, vec![unknown]).await;
        assert_eq!(shown(answer), json!({"event": "unknown_country"}));

        let none = json!({"settings": []}).to_string();
        for answers in [
            vec![json!({"errors": [{"code": 400, "detail": "secret"}]}).to_string()],
            vec![none.clone(), none],
            vec!["secret}".to_owned()],
            vec![format!("\"{}\"", "secret".repeat(MAX_ANSWER / 6))],
        ] {
            let (answer, _) = asked(SERVICE, None, answers).await;
            let error = format!("{:#}", answer.err().unwrap());
            assert!(!error.contains("secret"), "{error}");
        }
    }

    #[tokio::test]
    async fn sends_nothing_to_another_server() {
        let (answer, requests) = asked("other.example", None, vec![String::new()]).await;
        assert!(answer.is_err());
        assert!(requests.is_empty());
    }

    #[tokio::test]
    async fn reads_where_the_program_listens() {
        let start = "VERSION 1\nSTATUS TYPE=version\nCMETHOD meek_lite socks5 127.0.0.1:4000\n";
        let found = address(start.as_bytes()).await.unwrap();
        assert_eq!(found, SocketAddr::from(([127, 0, 0, 1], 4000)));
        for start in [
            "",
            "CMETHOD-ERROR meek_lite none\n",
            "CMETHOD meek_lite socks5 192.0.2.1:4000\n",
            "CMETHOD obfs4 socks5 127.0.0.1:4000\n",
        ] {
            assert!(address(start.as_bytes()).await.is_err(), "{start}");
        }
    }
}
