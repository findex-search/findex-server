//! The Server side of Modules: what Modules may call ([`ServerCore`]), the HTTP fallback that
//! forwards Module routes, and the TCP listeners of enabled Modules.

use std::sync::{Arc, Weak};

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use findex_engine::{Query, Sort};
use findex_modules::{Core, HttpRequest, Module};
use findex_proto::v1::{
    Attributes, Availability, EntryKind, MatchOptions, QueryRequest, QueryResponse,
    Result as QueryResult, SortField, SourcesResponse,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::AppState;

/// Largest request body forwarded to a Module.
const MAX_BODY: usize = 1 << 20;
/// A Module's search still looking after this long answers with what it found (`partial`): well
/// inside the time a Module has per call.
const MAX_SEARCH: std::time::Duration = std::time::Duration::from_secs(6);
/// Open connections per Module listener; more wait in the accept queue.
const MAX_CONNECTIONS: usize = 64;
/// A connection idle this long is closed.
const IDLE: std::time::Duration = std::time::Duration::from_secs(300);
/// A reply that can't be written within this time closes the connection.
const WRITE: std::time::Duration = std::time::Duration::from_secs(30);
/// Response headers a Module may not set: hop-by-hop, framing, cookies, cross-origin grants.
const DROPPED_HEADERS: &[&str] = &[
    "set-cookie",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "upgrade",
    "trailer",
    "te",
    "proxy-authenticate",
    "content-security-policy",
    "x-content-type-options",
];

/// What Modules reach: Queries and Sources as a User, and User logins. Holds the state weakly, because the
/// state owns the Modules.
pub struct ServerCore(pub(crate) Weak<AppState>);

/// Turns a findex Protocol Query into an engine Query. Refuses what the engine can't honour yet,
/// instead of returning results that look right but aren't.
fn to_engine(request: &QueryRequest, owner: i64) -> Result<Query, String> {
    // Match options become global modifiers of findex Query Syntax (`?case:` …).
    let prefix = |o: Option<&MatchOptions>| {
        let Some(o) = o else {
            return String::new();
        };
        [
            (o.match_case, "?case:"),
            (o.match_whole_word, "?ww:"),
            (o.match_path, "?path:"),
            (o.regex, "?regex:"),
            (o.match_prefix, "?prefix:"),
            (o.match_suffix, "?suffix:"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .fold(String::new(), |mut out, (_, m)| {
            out.push_str(m);
            out.push(' ');
            out
        })
    };
    let (query_mods, filter_mods) = (
        prefix(request.options.as_ref()),
        prefix(request.filter_options.as_ref()),
    );
    // Global modifiers apply to everything after them, so they can't differ between the two parts.
    if !filter_mods.is_empty() && filter_mods != query_mods {
        return Err(
            "Filter match options that differ from the Query's aren't supported yet".into(),
        );
    }
    let sort = match request.sort() {
        SortField::Unspecified | SortField::Name => Sort::Name,
        SortField::Size => Sort::Size,
        SortField::DateModified => Sort::DateModified,
        other => {
            return Err(format!(
                "sorting by {} isn't supported yet",
                other.as_str_name()
            ));
        }
    };
    // A filter narrows the Query: AND is the loosest operator, so appending it does exactly that.
    let text = format!("{query_mods}{} {}", request.query, request.filter)
        .trim()
        .to_owned();
    Ok(Query {
        text,
        sort,
        descending: request.descending,
        offset: usize::try_from(request.offset).unwrap_or(usize::MAX),
        count: usize::try_from(request.count).unwrap_or(0),
        owner: Some(owner),
        now_ns: None,
        deadline: Some(std::time::Instant::now() + MAX_SEARCH),
    })
}

impl Core for ServerCore {
    fn search(&self, user: i64, request: &QueryRequest) -> Result<QueryResponse, String> {
        let state = self.0.upgrade().ok_or("server is shutting down")?;
        let query = to_engine(request, user)?;
        let result = state
            .engine
            .read()
            .search(&query)
            .map_err(|e| e.to_string())?;
        let results = result
            .hits
            .into_iter()
            .map(|h| {
                let online = state.live.is_online(h.device_id);
                QueryResult {
                    device_id: h.device_id.to_string(),
                    device_name: h.device,
                    display_parent_path: h.parent_path,
                    display_name: h.name,
                    kind: if h.folder {
                        EntryKind::Folder
                    } else {
                        EntryKind::File
                    }
                    .into(),
                    attributes: Some(Attributes {
                        size: h.size.and_then(|s| u64::try_from(s).ok()),
                        date_modified_ns: h.mtime_ns,
                        ..Attributes::default()
                    }),
                    availability: if online {
                        Availability::Online
                    } else {
                        Availability::Offline
                    }
                    .into(),
                    ..QueryResult::default()
                }
            })
            .collect();
        Ok(QueryResponse {
            total_results: result.total as u64,
            results,
            partial: result.partial,
            ..QueryResponse::default()
        })
    }

    fn sources(&self, user: i64) -> Result<SourcesResponse, String> {
        let state = self.0.upgrade().ok_or("server is shutting down")?;
        crate::sources_api::message(&state, user)
    }

    /// Modules speak protocols the core can't secure (ETP is plaintext), so they never see a
    /// User's password: the secret must be one of that User's API Tokens.
    fn login(&self, user: &str, token: &str) -> Option<i64> {
        let state = self.0.upgrade()?;
        let catalog = state.read()?;
        let owner = catalog
            .user_by_token(&crate::auth::secret_hash(token.trim()))
            .ok()??;
        (catalog.user_id(user).ok()?? == owner).then_some(owner)
    }
}

/// True when an `Origin` header is absent (non-browser client) or names an allowed host.
fn origin_allowed(h: &HeaderMap) -> bool {
    let Some(origin) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = origin.split("://").nth(1).unwrap_or(origin);
    let mut fake = HeaderMap::new();
    match host.parse() {
        Ok(v) => {
            fake.insert(header::HOST, v);
            crate::search_api::host_allowed(&fake)
        }
        Err(_) => false,
    }
}

/// Router fallback: forwards requests on an enabled Module's route, 404 otherwise. The core
/// checks `Host` and `Origin` and authenticates the caller before the Module sees anything.
pub async fn http(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let Some(module) = state.modules().for_route(&path).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (parts, body) = request.into_parts();
    if !origin_allowed(&parts.headers) || !crate::search_api::host_allowed(&parts.headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(body): Result<Bytes, _> = axum::body::to_bytes(body, MAX_BODY).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let req = HttpRequest {
        method: parts.method.as_str().to_owned(),
        path,
        query: parts.uri.query().unwrap_or_default().to_owned(),
        headers: parts
            .headers
            .iter()
            .filter(|(k, _)| *k != header::COOKIE && *k != header::AUTHORIZATION)
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect(),
        body: body.to_vec(),
        caller: None,
    };
    let headers = parts.headers;
    let Ok(user) =
        tokio::task::spawn_blocking(move || crate::auth::authenticate(&state, &headers)).await
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match module.handle_http(req, user).await {
        Ok(reply) => response(reply),
        Err(e) => {
            tracing::error!(error = format!("{e:#}"), "module request failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn response(reply: findex_modules::HttpResponse) -> Response {
    let mut out = Response::new(Body::from(reply.body));
    *out.status_mut() = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (k, v) in reply.headers {
        let lower = k.to_ascii_lowercase();
        if DROPPED_HEADERS.contains(&lower.as_str()) || lower.starts_with("access-control-") {
            continue;
        }
        if let (Ok(k), Ok(v)) = (HeaderName::try_from(k), HeaderValue::try_from(v)) {
            out.headers_mut().append(k, v);
        }
    }
    // Module replies share the core's origin: a page a Module returns must not run scripts that
    // could use the visitor's login session.
    let h = out.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'; frame-ancestors 'none'"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    out
}

/// Starts the TCP listeners of every enabled Module. A listener that can't bind is logged and
/// skipped.
pub async fn start_listeners(state: &Arc<AppState>) {
    for module in state.modules().all() {
        if !module.enabled() {
            continue;
        }
        for l in &module.info().tcp_listeners {
            let bind = module
                .value(&format!("{}.bind", l.name))
                .unwrap_or_else(|| l.default_bind.clone());
            match tokio::net::TcpListener::bind(&bind).await {
                Ok(listener) => {
                    tracing::info!(module = module.info().name, listener = l.name, %bind, "module listening");
                    tokio::spawn(accept(listener, Arc::clone(module), l.name.clone()));
                }
                Err(e) => {
                    tracing::error!(module = module.info().name, %bind, error = %e, "module listener failed to bind");
                }
            }
        }
    }
}

async fn accept(listener: tokio::net::TcpListener, module: Arc<Module>, name: String) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                // Typically out of file descriptors: back off instead of spinning.
                tracing::warn!(module = module.info().name, error = %e, "accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                continue;
            }
        };
        let module = Arc::clone(&module);
        let name = name.clone();
        tokio::spawn(async move {
            if let Err(e) = connection(stream, module, name).await {
                tracing::debug!(%peer, error = format!("{e:#}"), "module connection ended");
            }
            drop(permit);
        });
    }
}

/// One TCP connection, served by its own Module instance. Closed when idle, when a write
/// stalls, when the Module asks, traps or times out, or when it is disabled.
async fn connection(
    mut stream: tokio::net::TcpStream,
    module: Arc<Module>,
    listener: String,
) -> anyhow::Result<()> {
    let (mut conn, out) = module.tcp_open(&listener).await?;
    tokio::time::timeout(WRITE, stream.write_all(&out.data)).await??;
    if out.close {
        return Ok(());
    }
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = tokio::time::timeout(IDLE, stream.read(&mut buf)).await??;
        if n == 0 || !module.enabled() {
            return Ok(());
        }
        let out = conn.receive(&buf[..n]).await?;
        tokio::time::timeout(WRITE, stream.write_all(&out.data)).await??;
        if out.close {
            return Ok(());
        }
    }
}
