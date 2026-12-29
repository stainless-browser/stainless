//! Pages for the administrator, on a port of their own. They show sizes and random IDs, because
//! the server knows no more. Every request needs the password.

use crate::database::back_up;
use crate::server::{Answer, Server, Shared, lock};
use crate::store::{Overview, StoredDevice, StoredGroup};
use crate::{Refusal, unix_seconds};
use actix_web::body::{BodyStream, MessageBody};
use actix_web::dev::{Server as Running, ServiceRequest, ServiceResponse};
use actix_web::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST,
    HeaderName, LOCATION, ORIGIN, REFERRER_POLICY, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use actix_web::http::{Method, StatusCode};
use actix_web::middleware::{DefaultHeaders, Next, from_fn};
use actix_web::web::{self, Bytes, Data};
use actix_web::{App, HttpRequest, HttpResponse, HttpServer};
use anyhow::{Context, anyhow, ensure};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use futures_util::stream::unfold;
use stainless_sync::{Id, from_hex, to_hex};
use std::fmt::Write;
use std::fs::File;
use std::io::Read;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

const MIN_PASSWORD: usize = 12;
/// In a minute. After that, nobody gets in until it is over.
const MAX_WRONG_PASSWORDS: u32 = 10;
const CHUNK: u64 = 1 << 20;
const POLICY: &str = "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; \
                      frame-ancestors 'none'";
const REALM: &str = "Basic realm=\"Stainless sync server\", charset=\"UTF-8\"";

/// Who may use the dashboard.
pub struct Dashboard {
    /// The hash of the password.
    password: Vec<u8>,
    started: Instant,
    wrong: Mutex<WrongPasswords>,
}

#[derive(Default)]
struct WrongPasswords {
    minute: u64,
    count: u32,
}

fn hash(password: &[u8]) -> Vec<u8> {
    digest(&SHA256, password).as_ref().to_vec()
}

impl Dashboard {
    pub fn new(password: &str) -> anyhow::Result<Self> {
        ensure!(
            password.chars().count() >= MIN_PASSWORD,
            "The password of the dashboard needs at least {MIN_PASSWORD} characters"
        );
        Ok(Self {
            password: hash(password.as_bytes()),
            started: Instant::now(),
            wrong: Mutex::default(),
        })
    }

    pub(crate) fn listen(self, server: Shared, listener: TcpListener) -> anyhow::Result<Running> {
        let dashboard = Data::new(self);
        Ok(HttpServer::new(move || {
            App::new()
                .app_data(server.clone())
                .app_data(dashboard.clone())
                .wrap(from_fn(check))
                .wrap(
                    DefaultHeaders::new()
                        .add((CACHE_CONTROL, "no-store"))
                        .add((CONTENT_SECURITY_POLICY, POLICY))
                        // Browsers send no Origin with "no-referrer".
                        .add((REFERRER_POLICY, "same-origin"))
                        .add((X_CONTENT_TYPE_OPTIONS, "nosniff")),
                )
                .route("/", web::get().to(show))
                .route("/dashboard.css", web::get().to(style))
                .route("/backup", web::post().to(download_backup))
                .route("/invitations", web::post().to(invite))
                .route("/invitations/{hash}/revoke", web::post().to(revoke))
                .route("/devices/{id}/block", web::post().to(block))
                .route("/devices/{id}/unblock", web::post().to(unblock))
        })
        .workers(1)
        .listen(listener)
        .context("Cannot listen for the dashboard")?
        .run())
    }

    /// Why a request may not go on.
    fn refuse(&self, request: &HttpRequest, minute: u64) -> Option<HttpResponse> {
        let refusal = |status, text: &'static str| {
            let mut answer = HttpResponse::build(status);
            answer.insert_header((CONTENT_TYPE, "text/plain; charset=utf-8"));
            if status == StatusCode::UNAUTHORIZED {
                answer.insert_header((WWW_AUTHENTICATE, REALM));
            }
            Some(answer.body(text))
        };
        let header = |name: HeaderName| request.headers().get(name)?.to_str().ok();

        let mut wrong = lock(&self.wrong);
        if wrong.minute != minute {
            *wrong = WrongPasswords { minute, count: 0 };
        }
        if wrong.count >= MAX_WRONG_PASSWORDS {
            return refusal(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many wrong passwords. Try again in a minute",
            );
        }
        let Some(authorization) = header(AUTHORIZATION) else {
            return refusal(StatusCode::UNAUTHORIZED, "This needs the password");
        };
        if !self.is_password(authorization) {
            wrong.count += 1;
            return refusal(StatusCode::UNAUTHORIZED, "The password is wrong");
        }
        // A browser that knows the password also sends it when another site asks for something.
        if request.method() != Method::GET {
            let origin = header(ORIGIN).and_then(|origin| origin.split_once("://"));
            if origin.is_none() || origin.map(|(_, host)| host) != header(HOST) {
                return refusal(StatusCode::FORBIDDEN, "Another site asked for this");
            }
        }
        None
    }

    /// The name before the password can be anything.
    fn is_password(&self, authorization: &str) -> bool {
        authorization
            .split_once(' ')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
            .and_then(|(_, value)| BASE64.decode(value.trim()).ok())
            .and_then(|value| {
                let colon = value.iter().position(|&byte| byte == b':')?;
                Some(hash(&value[colon + 1..]))
            })
            .is_some_and(|hash| verify_slices_are_equal(&hash, &self.password).is_ok())
    }
}

async fn check(
    request: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> actix_web::Result<ServiceResponse<impl MessageBody>> {
    let refusal = request
        .app_data::<Data<Dashboard>>()
        .ok_or_else(|| anyhow!("The dashboard is missing"))
        .map_err(Refusal::from)?
        .refuse(request.request(), unix_seconds() / 60);
    Ok(match refusal {
        Some(answer) => request.into_response(answer).map_into_right_body(),
        None => next.call(request).await?.map_into_left_body(),
    })
}

async fn style() -> HttpResponse {
    HttpResponse::Ok()
        .insert_header((CONTENT_TYPE, "text/css; charset=utf-8"))
        .body(include_str!("dashboard.css"))
}

async fn show(server: Shared, dashboard: Data<Dashboard>) -> Answer<HttpResponse> {
    page(&server, &dashboard, None).await
}

async fn invite(server: Shared, dashboard: Data<Dashboard>) -> Answer<HttpResponse> {
    let invitation = server
        .with_store(|store, _| Ok(store.invite(unix_seconds())?))
        .await?;
    page(&server, &dashboard, Some(&invitation)).await
}

async fn revoke(server: Shared, hash: web::Path<String>) -> Answer<HttpResponse> {
    let hash = from_hex(&hash).ok_or(Refusal::NotFound)?;
    server
        .with_store(move |store, _| store.revoke(&hash))
        .await?;
    Ok(back())
}

async fn block(server: Shared, device: web::Path<String>) -> Answer<HttpResponse> {
    set_blocked(&server, &device, true).await
}

async fn unblock(server: Shared, device: web::Path<String>) -> Answer<HttpResponse> {
    set_blocked(&server, &device, false).await
}

async fn set_blocked(server: &Data<Server>, device: &str, blocked: bool) -> Answer<HttpResponse> {
    let device: Id = from_hex(device)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Refusal::NotFound)?;
    let group = server
        .with_store(move |store, _| store.set_blocked(&device, blocked))
        .await?;
    // A request of the device could be waiting for news.
    server.wake(&group);
    Ok(back())
}

/// Shows the dashboard again, without sending the form twice when it is loaded again.
fn back() -> HttpResponse {
    HttpResponse::SeeOther()
        .insert_header((LOCATION, "/"))
        .finish()
}

async fn download_backup(server: Shared) -> Answer<HttpResponse> {
    let database = server
        .with_store(|store, _| Ok(store.path().map(Path::to_owned)))
        .await?
        .ok_or(Refusal::NotFound)?;
    // Nobody waits for the copy. The file has no name once it is open, so it goes away by itself.
    let (file, size) = web::block(move || {
        let folder = database
            .parent()
            .filter(|path| !path.as_os_str().is_empty());
        let copy = tempfile::Builder::new()
            .prefix(".sync-backup-")
            .tempfile_in(folder.unwrap_or(".".as_ref()))
            .context("Cannot make a file for the backup")?;
        back_up(&database, copy.path())?;
        let file = copy.into_file();
        let size = file.metadata().context("Cannot read the backup")?.len();
        anyhow::Ok((file, size))
    })
    .await
    .map_err(|_| anyhow!("The server is stopping"))??;
    let name = "attachment; filename=\"stainless-sync.db\"";
    Ok(HttpResponse::Ok()
        .insert_header((CONTENT_TYPE, "application/octet-stream"))
        .insert_header((CONTENT_DISPOSITION, name))
        .no_chunking(size)
        .body(BodyStream::new(unfold(Some(file), read_chunk))))
}

type Chunk = std::io::Result<Bytes>;

async fn read_chunk(file: Option<File>) -> Option<(Chunk, Option<File>)> {
    let mut file = file?;
    let read = web::block(move || {
        let mut chunk = Vec::new();
        file.by_ref().take(CHUNK).read_to_end(&mut chunk)?;
        Ok((chunk, file))
    })
    .await
    .unwrap_or_else(|_| Err(std::io::Error::other("The server is stopping")));
    match read {
        Ok((chunk, _)) if chunk.is_empty() => None,
        Ok((chunk, file)) => Some((Ok(chunk.into()), Some(file))),
        Err(error) => {
            eprintln!("Cannot read the backup: {error}");
            Some((Err(error), None))
        }
    }
}

async fn page(
    server: &Data<Server>,
    dashboard: &Dashboard,
    invitation: Option<&str>,
) -> Answer<HttpResponse> {
    let now = unix_seconds();
    let overview = server
        .with_store(move |store, _| store.overview(now))
        .await?;
    let running = dashboard.started.elapsed().as_secs();
    let html = render(&overview, server, running, now, invitation)
        .map_err(|_| anyhow!("Cannot write the page"))?;
    Ok(HttpResponse::Ok()
        .insert_header((CONTENT_TYPE, "text/html; charset=utf-8"))
        .body(html))
}

/// Everything in it is a number, hexadecimal or the checked address, so nothing needs escaping.
fn render(
    overview: &Overview,
    server: &Server,
    running: u64,
    now: u64,
    invitation: Option<&str>,
) -> Result<String, std::fmt::Error> {
    let limits = &server.settings.limits;
    let mut html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Stainless sync server</title>
<link rel="stylesheet" href="/dashboard.css">
</head>
<body>
<main>
<h1>Stainless sync server</h1>
<table>
<tr><th scope="row">Address</th><td>{url}</td></tr>
<tr><th scope="row">Version</th><td>{version}</td></tr>
<tr><th scope="row">Running for</th><td>{running}</td></tr>
<tr><th scope="row">Database</th><td>{bytes}</td></tr>
</table>
<h2>Limits</h2>
<table>
<tr><th scope="row">Storage of a group</th><td>{max_bytes}</td></tr>
<tr><th scope="row">Devices of a group</th><td>{devices}</td></tr>
<tr><th scope="row">Requests of a group in a minute</th><td>{requests}</td></tr>
</table>
<p>To change them, change the settings of the server and start it again.</p>
<h2>Invitations</h2>
"#,
        url = server.settings.url,
        version = env!("CARGO_PKG_VERSION"),
        running = duration(running),
        bytes = size(overview.bytes),
        max_bytes = size(limits.bytes),
        devices = limits.devices,
        requests = limits.requests,
    );
    if let Some(invitation) = invitation {
        writeln!(
            html,
            r#"<p class="code" role="status">New invitation: <code>{invitation}</code><br>
It works once, for 7 days, and is shown only now.</p>"#
        )?;
    }
    if overview.invitations.is_empty() {
        html += "<p>No invitation is open.</p>\n";
    } else {
        html += "<table>\n<tr><th scope=\"col\">Open invitation</th><th scope=\"col\">Ends in</th>\
                 <th scope=\"col\">Action</th></tr>\n";
        for (index, invitation) in overview.invitations.iter().enumerate() {
            writeln!(
                html,
                "<tr><td>{number}</td><td>{left}</td><td>{button}</td></tr>",
                number = index + 1,
                left = duration(invitation.expires.saturating_sub(now)),
                button = button(
                    &format!("/invitations/{}/revoke", to_hex(&invitation.hash)),
                    "Revoke",
                    &format!("invitation {}", index + 1),
                ),
            )?;
        }
        html += "</table>\n";
    }
    write!(
        html,
        "<p>{invite}</p>\n<h2>Groups</h2>\n\
         <p>{count} in all. Each one is a person with their devices. The server knows only random \
         IDs. A blocked device cannot sync, but keeps what it has. If it was stolen, remove it in \
         Stainless instead.</p>\n",
        invite = button("/invitations", "Make an invitation", ""),
        count = overview.group_count,
    )?;
    if (overview.groups.len() as u64) < overview.group_count {
        writeln!(
            html,
            "<p>These are the {} that use the most storage.</p>",
            overview.groups.len()
        )?;
    }
    for group in &overview.groups {
        render_group(&mut html, group)?;
    }
    html += "<h2>Backup</h2>\n";
    if overview.is_file {
        writeln!(
            html,
            "<p>A copy of the database. It is encrypted as on the server, and has no invitation \
             codes.</p>\n<p>{}</p>",
            button("/backup", "Download a backup", ""),
        )?;
    } else {
        html += "<p>The database is in PostgreSQL. Back it up with <code>pg_dump</code>.</p>\n";
    }
    html += "</main>\n</body>\n</html>\n";
    Ok(html)
}

fn render_group(html: &mut String, group: &StoredGroup) -> std::fmt::Result {
    write!(
        html,
        "<h3>Group <code>{}</code></h3>\n<p>Uses {}</p>\n<table>\n<tr><th scope=\"col\">Device\
         </th><th scope=\"col\">Status</th><th scope=\"col\">Action</th></tr>\n",
        to_hex(&group.id),
        size(group.bytes),
    )?;
    for StoredDevice { id, blocked } in &group.devices {
        let id = to_hex(id);
        let (status, action, name) = if *blocked {
            (
                "<span class=\"blocked\">Blocked</span>",
                "unblock",
                "Allow again",
            )
        } else {
            ("Allowed", "block", "Block")
        };
        let button = button(
            &format!("/devices/{id}/{action}"),
            name,
            &format!("device {id}"),
        );
        writeln!(
            html,
            "<tr><td><code>{id}</code></td><td>{status}</td><td>{button}</td></tr>"
        )?;
    }
    html.push_str("</table>\n");
    Ok(())
}

/// `what` tells buttons with the same text apart for screen readers.
fn button(action: &str, text: &str, what: &str) -> String {
    let label = if what.is_empty() {
        String::new()
    } else {
        format!(" aria-label=\"{text}: {what}\"")
    };
    format!("<form method=\"post\" action=\"{action}\"><button{label}>{text}</button></form>")
}

fn size(bytes: u64) -> String {
    match bytes {
        0..1000 => format!("{bytes} bytes"),
        1000..1_000_000 => format!("{} KB", bytes / 1000),
        _ => format!("{}.{} MB", bytes / 1_000_000, bytes / 100_000 % 10),
    }
}

fn duration(seconds: u64) -> String {
    let (number, unit) = match seconds {
        0..60 => return "less than a minute".into(),
        60..3600 => (seconds / 60, "minute"),
        3600..86400 => (seconds / 3600, "hour"),
        _ => (seconds / 86400, "day"),
    };
    let plural = if number == 1 { "" } else { "s" };
    format!("{number} {unit}{plural}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_readable() {
        for (bytes, text) in [
            (999, "999 bytes"),
            (1000, "1 KB"),
            (999_999, "999 KB"),
            (50_000_000, "50.0 MB"),
            (1_250_000, "1.2 MB"),
        ] {
            assert_eq!(size(bytes), text);
        }
        for (seconds, text) in [
            (59, "less than a minute"),
            (60, "1 minute"),
            (7200, "2 hours"),
            (7 * 86400, "7 days"),
        ] {
            assert_eq!(duration(seconds), text);
        }
    }

    #[test]
    fn short_passwords_are_refused() {
        assert!(Dashboard::new("elevenchars").is_err());
        assert!(Dashboard::new("twelve chars").is_ok());
    }
}
