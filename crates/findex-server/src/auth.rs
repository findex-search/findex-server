//! Authentication for the HTTP API: Argon2id passwords, API Tokens (Bearer) and login sessions
//! (cookie). Secrets are only ever stored hashed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::AppState;

/// Cookie name. `__Host-` makes browsers refuse it unless Secure, host-only and `Path=/`.
const COOKIE: &str = "__Host-findex";
const SESSION_TTL: Duration = Duration::from_hours(12);
/// OWASP's Argon2id recommendation: 19 MiB, 2 passes, 1 lane.
const M_COST: u32 = 19_456;
const T_COST: u32 = 2;
const P_COST: u32 = 1;

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Parses hex.
///
/// # Errors
/// Odd length or non-hex characters.
pub fn unhex(s: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(s.len().is_multiple_of(2), "hex string has odd length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| anyhow::anyhow!("invalid hex")))
        .collect()
}

fn random<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("random source: {e}"))?;
    Ok(b)
}

fn argon2(m: u32, t: u32, p: u32) -> anyhow::Result<Argon2<'static>> {
    let params =
        Params::new(m, t, p, Some(32)).map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hashes a password: `argon2id$m=…,t=…,p=…$<salt hex>$<hash hex>`.
///
/// # Errors
/// Randomness or Argon2 failures.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = random::<16>()?;
    let mut out = [0u8; 32];
    argon2(M_COST, T_COST, P_COST)?
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))?;
    Ok(format!(
        "argon2id$m={M_COST},t={T_COST},p={P_COST}${}${}",
        hex(&salt),
        hex(&out)
    ))
}

/// A valid hash of a random password, verified against for unknown users.
static DUMMY_HASH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    hash_password("findex-dummy")
        .unwrap_or_else(|_| format!("argon2id$m={M_COST},t={T_COST},p={P_COST}$00$00"))
});

/// Constant-time equality of two byte strings of equal length.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Checks a password against a stored hash; any malformed hash simply fails.
#[must_use]
pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    let [alg, params, salt, hash] = parts.as_slice() else {
        return false;
    };
    let mut costs = [0u32; 3];
    for (slot, kv) in costs.iter_mut().zip(params.split(',')) {
        *slot = kv
            .split_once('=')
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
    }
    let (Ok(salt), Ok(expected)) = (unhex(salt), unhex(hash)) else {
        return false;
    };
    let Ok(a) = argon2(costs[0], costs[1], costs[2]) else {
        return false;
    };
    let mut out = vec![0u8; expected.len()];
    *alg == "argon2id"
        && a.hash_password_into(password.as_bytes(), &salt, &mut out)
            .is_ok()
        && ct_eq(&out, &expected)
}

/// A new API Token (`fdx_` + 64 hex digits). Shown once; only its hash is stored.
///
/// # Errors
/// Randomness failures.
pub fn new_token() -> anyhow::Result<String> {
    Ok(format!("fdx_{}", hex(&random::<32>()?)))
}

/// SHA-256 of a token or secret: fine for 256-bit random values, which can't be brute-forced.
#[must_use]
pub fn secret_hash(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

/// Logged-in browser sessions, in memory (a restart logs everyone out).
#[derive(Default)]
pub struct Sessions(Mutex<HashMap<Vec<u8>, (i64, Instant)>>);

impl Sessions {
    fn start(&self, user: i64) -> anyhow::Result<String> {
        let id = hex(&random::<32>()?);
        let mut map = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("sessions lock poisoned"))?;
        map.retain(|_, (_, exp)| *exp > Instant::now());
        map.insert(secret_hash(&id), (user, Instant::now() + SESSION_TTL));
        Ok(id)
    }

    fn user(&self, id: &str) -> Option<i64> {
        let map = self.0.lock().ok()?;
        map.get(&secret_hash(id))
            .filter(|(_, exp)| *exp > Instant::now())
            .map(|(u, _)| *u)
    }

    fn end(&self, id: &str) {
        if let Ok(mut map) = self.0.lock() {
            map.remove(&secret_hash(id));
        }
    }
}

fn cookie_value(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// The User of a login session (cookie only, never an API Token). Used where a leaked API
/// Token must not be enough, such as Server administration: tokens also travel over plaintext
/// Module protocols (ETP).
pub fn session_user(state: &AppState, headers: &HeaderMap) -> Option<i64> {
    cookie_value(headers).and_then(|id| state.sessions.user(id))
}

/// The authenticated User: a Bearer API Token, or a session cookie. Call from a blocking task
/// (it reads the Catalog).
pub fn authenticate(state: &AppState, headers: &HeaderMap) -> Option<i64> {
    if let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        let catalog = state.catalog.lock().ok()?;
        return catalog
            .user_by_token(&secret_hash(token.trim()))
            .ok()
            .flatten();
    }
    cookie_value(headers).and_then(|id| state.sessions.user(id))
}

fn set_cookie(value: &str, max_age: u64) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age}"
    ))
    .ok()
}

/// The User id when `user` exists and `password` is right. Blocking (Argon2 and the Catalog).
pub fn check_password(state: &AppState, user: &str, password: &str) -> Option<i64> {
    let stored = state.catalog.lock().ok()?.password_of(user).ok()?;
    let Some((user_id, hash)) = stored else {
        // Same Argon2 work for unknown users, so timing doesn't reveal which users exist.
        let _ = verify_password(password, &DUMMY_HASH);
        return None;
    };
    verify_password(password, &hash).then_some(user_id)
}

/// `POST /api/v1/login` with JSON `{"user": …, "password": …}`. Sets the session cookie.
pub async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !crate::search_api::host_allowed(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let user = body["user"].as_str().unwrap_or_default().to_owned();
    let password = body["password"].as_str().unwrap_or_default().to_owned();
    let outcome = tokio::task::spawn_blocking(move || {
        let user_id = check_password(&state, &user, &password)?;
        state.sessions.start(user_id).ok()
    })
    .await
    .ok()
    .flatten();
    match outcome.and_then(|id| set_cookie(&id, SESSION_TTL.as_secs())) {
        Some(cookie) => ([(header::SET_COOKIE, cookie)], StatusCode::NO_CONTENT).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// Longest app name stored with an issued API Token.
const TOKEN_NAME_MAX: usize = 64;
/// Issued API Tokens per User and hour, so a script or a stuck app can't flood the Catalog.
const TOKENS_PER_HOUR: usize = 5;

/// When each User was last issued tokens (in memory; a restart resets the window).
static ISSUED: std::sync::LazyLock<Mutex<HashMap<i64, Vec<Instant>>>> =
    std::sync::LazyLock::new(Mutex::default);

/// Records one issuance for `user_id`; false when the hourly limit is reached.
fn may_issue(user_id: i64) -> bool {
    let Ok(mut issued) = ISSUED.lock() else {
        return false;
    };
    let times = issued.entry(user_id).or_default();
    times.retain(|t| t.elapsed() < Duration::from_secs(3600));
    if times.len() >= TOKENS_PER_HOUR {
        return false;
    }
    times.push(Instant::now());
    true
}

/// `POST /api/v1/tokens` with `{"user", "password", "name"}`: issues a new API Token for an app
/// (such as the Android app's search), so the app never stores the password. 201 with
/// `{"token"}` (shown once), 400 for a bad name, 401 for wrong credentials, 429 after
/// [`TOKENS_PER_HOUR`] issuances in an hour. Revoked like any API Token.
pub async fn issue_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !crate::search_api::host_allowed(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let user = body["user"].as_str().unwrap_or_default().to_owned();
    let password = body["password"].as_str().unwrap_or_default().to_owned();
    let name = body["name"].as_str().unwrap_or_default().trim().to_owned();
    if name.is_empty()
        || name.chars().count() > TOKEN_NAME_MAX
        || name.chars().any(char::is_control)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let issued = tokio::task::spawn_blocking(move || {
        let user_id = check_password(&state, &user, &password).ok_or(StatusCode::UNAUTHORIZED)?;
        if !may_issue(user_id) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let failed = StatusCode::INTERNAL_SERVER_ERROR;
        let token = new_token().map_err(|_| failed)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .ok_or(failed)?;
        state
            .catalog
            .lock()
            .map_err(|_| failed)?
            .add_api_token(user_id, &format!("app: {name}"), &secret_hash(&token), now)
            .map_err(|_| failed)?;
        tracing::info!(user = user_id, name, "api token issued");
        Ok(token)
    })
    .await
    .unwrap_or(Err(StatusCode::INTERNAL_SERVER_ERROR));
    match issued {
        Ok(token) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "token": token })),
        )
            .into_response(),
        Err(status) => status.into_response(),
    }
}

/// `POST /api/v1/logout`: ends the session and clears the cookie.
pub async fn logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(id) = cookie_value(&headers) {
        state.sessions.end(id);
    }
    match set_cookie("", 0) {
        Some(c) => ([(header::SET_COOKIE, c)], StatusCode::NO_CONTENT).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_verify_only_with_the_right_secret() -> anyhow::Result<()> {
        let stored = hash_password("correct horse")?;
        assert!(stored.starts_with("argon2id$m=19456,t=2,p=1$"));
        assert!(verify_password("correct horse", &stored));
        assert!(!verify_password("wrong", &stored));
        assert!(!verify_password("correct horse", "garbage"));
        assert_ne!(hash_password("correct horse")?, stored, "salted");
        Ok(())
    }

    #[test]
    fn tokens_are_random_and_hashed() -> anyhow::Result<()> {
        let (a, b) = (new_token()?, new_token()?);
        assert!(a.starts_with("fdx_") && a.len() == 68 && a != b);
        assert_eq!(secret_hash(&a).len(), 32);
        Ok(())
    }

    #[test]
    fn cookie_is_found_among_others() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-findex=abc; b=2"),
        );
        assert_eq!(cookie_value(&h), Some("abc"));
    }
}
