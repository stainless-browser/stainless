use crate::dashboard::Dashboard;
use crate::mailbox::{Mailboxes, Side};
use crate::{Refusal, Store, unix_seconds};
use actix_web::http::StatusCode;
use actix_web::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use actix_web::web::{self, Bytes, Data, Payload, Query};
use actix_web::{App, HttpRequest, HttpResponse, HttpServer, ResponseError};
use anyhow::{Context, anyhow};
use futures_util::future::try_join;
use serde::Deserialize;
use stainless_sync::{
    Authorization, Error, Id, MAX_BATCH, MAX_ENTRY, MAX_PAIRING, MAX_SNAPSHOT, Request,
    encode_list, from_hex,
};
use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

const INVITATION_SCHEME: &str = "Stainless-Invitation ";
/// Room for padding, header and signature.
const MAX_SEALED_BATCH: usize = MAX_BATCH + MAX_BATCH / 8;
const MAX_SEALED_SNAPSHOT: usize = MAX_SNAPSHOT + MAX_SNAPSHOT / 8;
/// Shorter than the usual minute after which proxies give up.
const MAX_WAIT_SECONDS: u64 = 50;
const MAX_WAITING: usize = 10_000;

#[derive(Debug, Clone)]
pub struct Limits {
    /// Of all batches and snapshots of a group.
    pub bytes: u64,
    pub devices: usize,
    /// Of a group, in a minute.
    pub requests: u32,
    /// Changes of the list of members.
    pub entries: u64,
    /// Of the batches in one answer.
    pub page_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 50_000_000,
            devices: 20,
            requests: 600,
            entries: 1000,
            page_bytes: 4_000_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    /// Scheme, host and port that people enter on their devices.
    pub url: String,
    pub limits: Limits,
}

/// The requests of each group in the current minute.
#[derive(Default)]
struct Minute {
    number: u64,
    requests: HashMap<Id, u32>,
}

pub(crate) struct Server {
    store: Mutex<Store>,
    pub(crate) settings: Settings,
    minute: Mutex<Minute>,
    waiting: Mutex<HashMap<Id, Arc<Notify>>>,
    mailboxes: Mutex<Mailboxes>,
}

pub(crate) type Answer<T> = Result<T, Refusal>;

/// Everything behind these locks is valid after a panic too: the database rolls back.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Server {
    /// Runs on a thread where it may wait for the disk.
    pub(crate) async fn with_store<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&mut Store, &Settings) -> Answer<T> + Send + 'static,
    ) -> Answer<T> {
        let server = Arc::clone(self);
        web::block(move || {
            let mut store = lock(&server.store);
            store.reconnect()?;
            work(&mut store, &server.settings)
        })
        .await
        .map_err(|_| anyhow!("The server is stopping"))?
    }

    fn count_request(&self, group: &Id) -> Answer<()> {
        let mut minute = lock(&self.minute);
        let now = unix_seconds() / 60;
        if minute.number != now {
            *minute = Minute {
                number: now,
                requests: HashMap::new(),
            };
        }
        let count = minute.requests.entry(*group).or_default();
        *count += 1;
        if *count > self.settings.limits.requests {
            return Err(Refusal::TooManyRequests);
        }
        Ok(())
    }

    /// Reads the request of a member. Who is none cannot make the server read much.
    async fn receive(
        self: &Arc<Self>,
        request: &HttpRequest,
        payload: Payload,
        limit: usize,
    ) -> Answer<(Id, Id, Bytes)> {
        let authorization = Authorization::from_header(header(request)?)?;
        let member = *authorization.member();
        let group = self
            .with_store(move |store, _| store.group_of(&member))
            .await?;
        self.count_request(&group)?;
        let body = self
            .authorize(request, payload, limit, authorization, group, false)
            .await?;
        Ok((group, member, body))
    }

    /// Checks the signature, and returns the body.
    async fn authorize(
        self: &Arc<Self>,
        request: &HttpRequest,
        payload: Payload,
        limit: usize,
        authorization: Authorization,
        group: Id,
        even_removed: bool,
    ) -> Answer<Bytes> {
        let body = read(payload, limit).await?;
        let method = request.method().to_string();
        let path = request.uri().to_string();
        let received = body.clone();
        self.with_store(move |store, settings| {
            let request = Request {
                server: &settings.url,
                method: &method,
                path: &path,
                body: &received,
            };
            store.authorize(
                &group,
                &authorization,
                &request,
                unix_seconds(),
                even_removed,
            )
        })
        .await?;
        Ok(body)
    }

    fn waiting(&self, group: &Id) -> Arc<Notify> {
        let mut waiting = lock(&self.waiting);
        if waiting.len() >= MAX_WAITING {
            waiting.retain(|_, notify| Arc::strong_count(notify) > 1);
        }
        Arc::clone(waiting.entry(*group).or_default())
    }

    pub(crate) fn wake(&self, group: &Id) {
        if let Some(notify) = lock(&self.waiting).get(group) {
            notify.notify_waiters();
        }
    }
}

impl ResponseError for Refusal {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Invalid(Error::NotAMember | Error::BadSignature | Error::WrongTime) => {
                StatusCode::UNAUTHORIZED
            }
            Self::Invalid(Error::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Invalid(Error::MissingEntries | Error::Forked) => StatusCode::CONFLICT,
            Self::Invalid(Error::Crypto) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Invalid(_) => StatusCode::BAD_REQUEST,
            Self::Invitation | Self::Blocked | Self::TooManyDevices => StatusCode::FORBIDDEN,
            Self::Exists | Self::Outdated => StatusCode::CONFLICT,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::Full => StatusCode::INSUFFICIENT_STORAGE,
        }
    }

    fn error_response(&self) -> HttpResponse {
        if let Self::Internal(error) = self {
            eprintln!("Internal error: {error:#}");
        }
        HttpResponse::build(self.status_code())
            .insert_header((CONTENT_TYPE, "text/plain; charset=utf-8"))
            .body(self.to_string())
    }
}

fn header(request: &HttpRequest) -> Answer<&str> {
    let value = request.headers().get(AUTHORIZATION);
    value
        .and_then(|value| value.to_str().ok())
        .ok_or(Refusal::Invalid(Error::NotAMember))
}

async fn read(payload: Payload, limit: usize) -> Answer<Bytes> {
    match payload.to_bytes_limited(limit).await {
        Ok(body) => Ok(body.map_err(|_| Error::Damaged)?),
        Err(_) => Err(Error::TooLarge.into()),
    }
}

fn bytes(body: Vec<u8>) -> HttpResponse {
    HttpResponse::Ok()
        .insert_header((CONTENT_TYPE, "application/cbor"))
        .insert_header((CACHE_CONTROL, "no-store"))
        .body(body)
}

pub(crate) type Shared = Data<Server>;

async fn create_group(
    server: Shared,
    request: HttpRequest,
    payload: Payload,
) -> Answer<HttpResponse> {
    let invitation = header(&request)?
        .strip_prefix(INVITATION_SCHEME)
        .ok_or(Refusal::Invitation)?
        .to_owned();
    let code = invitation.clone();
    server
        .with_store(move |store, _| store.is_invited(&code, unix_seconds()))
        .await?;
    let body = read(payload, MAX_ENTRY).await?;
    server
        .with_store(move |store, settings| {
            store.create(&invitation, &body, &settings.limits, unix_seconds())
        })
        .await?;
    Ok(HttpResponse::Created().finish())
}

async fn delete_group(
    server: Shared,
    request: HttpRequest,
    payload: Payload,
) -> Answer<HttpResponse> {
    let (group, ..) = server.receive(&request, payload, 0).await?;
    server
        .with_store(move |store, _| store.delete(&group))
        .await?;
    server.wake(&group);
    Ok(HttpResponse::NoContent().finish())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntriesQuery {
    #[serde(default)]
    from: u64,
}

async fn read_entries(
    server: Shared,
    request: HttpRequest,
    query: Query<EntriesQuery>,
    payload: Payload,
) -> Answer<HttpResponse> {
    let from = query.from;
    let authorization = Authorization::from_header(header(&request)?)?;
    let member = *authorization.member();
    let (group, removed) = server
        .with_store(move |store, _| store.group_ever_of(&member))
        .await?;
    // One that was removed cannot use up the requests of the others.
    server.count_request(if removed.is_some() { &member } else { &group })?;
    server
        .authorize(&request, payload, 0, authorization, group, true)
        .await?;
    let mut entries = server
        .with_store(move |store, _| store.entries(&group, from))
        .await?;
    if let Some(removed) = removed {
        // It learns that it was removed, but nothing after that.
        let known = (removed + 1).saturating_sub(from);
        entries.truncate(usize::try_from(known).unwrap_or(usize::MAX));
    }
    Ok(bytes(encode_list(entries)))
}

async fn add_entry(server: Shared, request: HttpRequest, payload: Payload) -> Answer<HttpResponse> {
    let (group, _, body) = server.receive(&request, payload, MAX_ENTRY).await?;
    server
        .with_store(move |store, settings| store.add_entry(&group, &body, &settings.limits))
        .await?;
    server.wake(&group);
    Ok(HttpResponse::NoContent().finish())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchesQuery {
    #[serde(default)]
    after: u64,
    /// The number of entries that the device knows. New ones end the waiting too.
    #[serde(default)]
    entries: u64,
    /// How many seconds to wait for something new.
    #[serde(default)]
    wait: u64,
}

async fn read_batches(
    server: Shared,
    request: HttpRequest,
    query: Query<BatchesQuery>,
    payload: Payload,
) -> Answer<HttpResponse> {
    let (group, member, _) = server.receive(&request, payload, 0).await?;
    let query = query.into_inner();
    let (after, entries) = (query.after, query.entries);
    let end = Instant::now() + Duration::from_secs(query.wait.min(MAX_WAIT_SECONDS));
    let waiting = server.waiting(&group);
    loop {
        // Listens before it looks, so that nothing gets lost in between.
        let news = waiting.notified();
        let mut news = std::pin::pin!(news);
        news.as_mut().enable();
        let (page, new_entries) = server
            .with_store(move |store, settings| {
                // It could have been removed while it waited.
                store.group_of(&member)?;
                let page = store.page(&group, after, &settings.limits)?;
                Ok((page, store.has_entries(&group, entries)?))
            })
            .await?;
        let empty = page.batches.is_empty() && page.snapshots.is_empty();
        if !empty || new_entries || tokio::time::timeout_at(end, news).await.is_err() {
            return Ok(bytes(page.to_bytes()));
        }
    }
}

async fn add_batch(server: Shared, request: HttpRequest, payload: Payload) -> Answer<HttpResponse> {
    let (group, member, body) = server.receive(&request, payload, MAX_SEALED_BATCH).await?;
    server
        .with_store(move |store, settings| {
            store.add_batch(&group, &member, &body, &settings.limits)
        })
        .await?;
    server.wake(&group);
    Ok(HttpResponse::NoContent().finish())
}

async fn read_snapshot(
    server: Shared,
    request: HttpRequest,
    snapshot: web::Path<u64>,
    payload: Payload,
) -> Answer<HttpResponse> {
    let (group, ..) = server.receive(&request, payload, 0).await?;
    let snapshot = server
        .with_store(move |store, _| store.snapshot(&group, *snapshot))
        .await?;
    Ok(bytes(snapshot))
}

async fn add_snapshot(
    server: Shared,
    request: HttpRequest,
    payload: Payload,
) -> Answer<HttpResponse> {
    let (group, member, body) = server
        .receive(&request, payload, MAX_SEALED_SNAPSHOT)
        .await?;
    server
        .with_store(move |store, settings| {
            store.add_snapshot(&group, &member, &body, &settings.limits)
        })
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

async fn open_mailbox(
    server: Shared,
    request: HttpRequest,
    payload: Payload,
) -> Answer<HttpResponse> {
    let (group, _, body) = server.receive(&request, payload, size_of::<Id>()).await?;
    let mailbox = Id::try_from(body.as_ref()).map_err(|_| Error::Damaged)?;
    lock(&server.mailboxes).open(group, mailbox, Instant::now())?;
    Ok(HttpResponse::Created().finish())
}

/// Knowing the mailbox is enough here: the new device does not belong to the group yet.
async fn put_message(
    server: Shared,
    path: web::Path<(String, Side)>,
    payload: Payload,
) -> Answer<HttpResponse> {
    let (mailbox, side) = path.into_inner();
    let mailbox = mailbox_id(&mailbox)?;
    lock(&server.mailboxes).get(&mailbox, side, Instant::now())?;
    let message = read(payload, MAX_PAIRING).await?;
    lock(&server.mailboxes).put(&mailbox, side, message, Instant::now())?;
    Ok(HttpResponse::NoContent().finish())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageQuery {
    /// How many seconds to wait for the message.
    #[serde(default)]
    wait: u64,
}

async fn read_message(
    server: Shared,
    path: web::Path<(String, Side)>,
    query: Query<MessageQuery>,
) -> Answer<HttpResponse> {
    let (mailbox, side) = path.into_inner();
    let mailbox = mailbox_id(&mailbox)?;
    let end = Instant::now() + Duration::from_secs(query.wait.min(MAX_WAIT_SECONDS));
    loop {
        let (_, news) = lock(&server.mailboxes).get(&mailbox, side, Instant::now())?;
        // Listens before it looks, so that nothing gets lost in between.
        let mut news = std::pin::pin!(news.notified());
        news.as_mut().enable();
        let (message, _) = lock(&server.mailboxes).get(&mailbox, side, Instant::now())?;
        if let Some(message) = message {
            return Ok(bytes(message.into()));
        }
        if tokio::time::timeout_at(end, news).await.is_err() {
            return Ok(HttpResponse::NoContent().finish());
        }
    }
}

fn mailbox_id(text: &str) -> Answer<Id> {
    from_hex(text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Refusal::NotFound)
}

/// Answers requests until the process is asked to stop.
#[actix_web::main]
pub async fn serve(
    store: Store,
    settings: Settings,
    listener: TcpListener,
    dashboard: Option<(Dashboard, TcpListener)>,
) -> anyhow::Result<()> {
    let server = Data::new(Server {
        store: Mutex::new(store),
        settings,
        minute: Mutex::default(),
        waiting: Mutex::default(),
        mailboxes: Mutex::default(),
    });
    let dashboard = dashboard
        .map(|(dashboard, listener)| dashboard.listen(server.clone(), listener))
        .transpose()?;
    let devices = HttpServer::new(move || {
        App::new()
            .app_data(server.clone())
            .route("/v1/health", web::get().to(HttpResponse::NoContent))
            .route("/v1/group", web::post().to(create_group))
            .route("/v1/group", web::delete().to(delete_group))
            .route("/v1/entries", web::get().to(read_entries))
            .route("/v1/entries", web::post().to(add_entry))
            .route("/v1/batches", web::get().to(read_batches))
            .route("/v1/batches", web::post().to(add_batch))
            .route("/v1/snapshots", web::post().to(add_snapshot))
            .route("/v1/snapshots/{id}", web::get().to(read_snapshot))
            .route("/v1/pairing", web::post().to(open_mailbox))
            .route("/v1/pairing/{mailbox}/{side}", web::put().to(put_message))
            .route("/v1/pairing/{mailbox}/{side}", web::get().to(read_message))
    })
    .listen(listener)
    .context("Cannot listen")?
    .run();
    let dashboard = async {
        match dashboard {
            Some(dashboard) => dashboard.await,
            None => Ok(()),
        }
    };
    try_join(devices, dashboard)
        .await
        .context("The server stopped")?;
    Ok(())
}
