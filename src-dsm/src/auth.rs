use axum::{
    body::Body,
    extract::Request,
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashMap,
    sync::LazyLock,
    time::{Duration, Instant},
};

const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);
const DSM_AUTH_CGI: &str = "/usr/syno/synoman/webman/modules/authenticate.cgi";

struct CachedSession {
    username: String,
    verified_at: Instant,
}

static SESSION_CACHE: LazyLock<Mutex<HashMap<[u8; 32], CachedSession>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static CGI_IPC_SECRET: LazyLock<RwLock<Option<String>>> = LazyLock::new(|| RwLock::new(None));

pub fn init_cgi_ipc_secret() -> String {
    let secret = format!("{}{}", nanoid::nanoid!(32), nanoid::nanoid!(32));
    *CGI_IPC_SECRET.write() = Some(secret.clone());
    secret
}

fn verify_cgi_ipc_secret(candidate: &str) -> bool {
    if candidate.is_empty() {
        return false;
    }
    let guard = CGI_IPC_SECRET.read();
    let Some(expected) = guard.as_deref() else {
        return false;
    };
    if candidate.len() != expected.len() {
        return false;
    }
    // Constant-time byte comparison
    let diff = candidate
        .as_bytes()
        .iter()
        .zip(expected.as_bytes().iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    diff == 0
}

fn extract_syno_token(headers: &HeaderMap, query: Option<&str>) -> String {
    if let Some(val) = headers
        .get("x-syno-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return val.to_owned();
    }
    if let Some(qs) = query {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "SynoToken"
                && !v.is_empty()
            {
                return v.to_owned();
            }
        }
    }
    String::new()
}

fn extract_cookie(headers: &HeaderMap) -> String {
    headers
        .get("x-dsm-cookie")
        .or_else(|| headers.get("cookie"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

fn extract_remote_addrs(headers: &HeaderMap) -> (String, Option<String>) {
    let raw_remote = headers
        .get("x-dsm-remote-addr")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1")
        .to_owned();

    let xff_first = headers
        .get("x-dsm-forwarded-for")
        .or_else(|| headers.get("x-forwarded-for"))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != raw_remote)
        .map(str::to_owned);

    (raw_remote, xff_first)
}

fn session_fingerprint(cookie: &str, token: &str, remote_addr: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(cookie.as_bytes());
    hasher.update([0]);
    hasher.update(token.as_bytes());
    hasher.update([0]);
    hasher.update(remote_addr.as_bytes());
    hasher.finalize().into()
}

pub fn is_valid_username(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 128
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
}

async fn run_authenticate_cgi_once(
    cookie: &str,
    syno_token: &str,
    remote_addr: &str,
) -> Option<String> {
    let mut cmd = tokio::process::Command::new(DSM_AUTH_CGI);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/syno/bin:/usr/syno/sbin")
        .env("REQUEST_METHOD", "GET")
        .env("HTTP_COOKIE", cookie)
        .env("REMOTE_ADDR", remote_addr);

    if !syno_token.is_empty() {
        cmd.env("HTTP_X_SYNO_TOKEN", syno_token)
            .env("QUERY_STRING", format!("SynoToken={syno_token}"));
    } else {
        cmd.env("QUERY_STRING", "");
    }

    let output = tokio::time::timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let raw_out = String::from_utf8_lossy(&output.stdout);
    let username = raw_out
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty() && !line.contains(':'))
        .unwrap_or("")
        .to_owned();

    if is_valid_username(&username) {
        Some(username)
    } else {
        None
    }
}

async fn check_dsm_admin_group(username: &str) -> Result<(), &'static str> {
    let id_out = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::process::Command::new("/usr/bin/id")
            .arg("-G")
            .arg(username)
            .output(),
    )
    .await
    .map_err(|_| "Group check timed out")?
    .map_err(|_| "Failed to verify DSM user groups")?;

    let groups_str = String::from_utf8_lossy(&id_out.stdout);
    let is_admin = groups_str
        .split_whitespace()
        .any(|gid| gid == "101" || gid == "0");

    if is_admin {
        Ok(())
    } else {
        Err("DSM user is not in the administrators group")
    }
}

pub enum AuthError {
    NeedCgiFallback,
    Denied(&'static str),
}

pub async fn verify_dsm_admin_session(
    cookie: String,
    syno_token: String,
    raw_remote: String,
    xff_remote: Option<String>,
    cgi_verified_user: Option<String>,
) -> Result<String, AuthError> {
    if std::env::var("VERGE_DSM_DEV_NO_AUTH").ok().as_deref() == Some("1") {
        return Ok("dev-admin".to_owned());
    }

    if !std::path::Path::new(DSM_AUTH_CGI).exists() {
        return Err(AuthError::Denied(
            "DSM authenticate.cgi not found (set VERGE_DSM_DEV_NO_AUTH=1 for non-DSM dev)",
        ));
    }

    if cookie.trim().is_empty() {
        return Err(AuthError::Denied("Missing DSM session cookie"));
    }

    let effective_remote = xff_remote.as_deref().unwrap_or(&raw_remote);
    let key = session_fingerprint(&cookie, &syno_token, effective_remote);
    {
        let mut cache = SESSION_CACHE.lock();
        cache.retain(|_, v| v.verified_at.elapsed() < AUTH_CACHE_TTL);
        if let Some(hit) = cache.get(&key) {
            return Ok(hit.username.clone());
        }
    }

    // Path A: api.cgi already executed authenticate.cgi inside DSM synoscgi context and proved its identity via .cgi-ipc.secret
    if let Some(cgi_user) = cgi_verified_user {
        if !is_valid_username(&cgi_user) {
            return Err(AuthError::Denied("Not logged into Synology DSM"));
        }
        check_dsm_admin_group(&cgi_user)
            .await
            .map_err(AuthError::Denied)?;
        SESSION_CACHE.lock().insert(
            key,
            CachedSession {
                username: cgi_user.clone(),
                verified_at: Instant::now(),
            },
        );
        return Ok(cgi_user);
    }

    // Path B: Try invoking authenticate.cgi directly from daemon (trying X-Forwarded-For first if behind DSM reverse proxy, then raw REMOTE_ADDR)
    let mut resolved = None;
    if let Some(ref xff) = xff_remote {
        resolved = run_authenticate_cgi_once(&cookie, &syno_token, xff).await;
    }
    if resolved.is_none() {
        resolved = run_authenticate_cgi_once(&cookie, &syno_token, &raw_remote).await;
    }

    let Some(username) = resolved else {
        // Ask api.cgi to execute authenticate.cgi in native synoscgi CGI context once if .cgi-ipc.secret is active
        if CGI_IPC_SECRET.read().is_some() {
            return Err(AuthError::NeedCgiFallback);
        }
        return Err(AuthError::Denied("Not logged into Synology DSM"));
    };

    check_dsm_admin_group(&username)
        .await
        .map_err(AuthError::Denied)?;

    SESSION_CACHE.lock().insert(
        key,
        CachedSession {
            username: username.clone(),
            verified_at: Instant::now(),
        },
    );

    Ok(username)
}

pub async fn dsm_auth_middleware(req: Request, next: Next) -> Response {
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }

    let cookie = extract_cookie(req.headers());
    let token = extract_syno_token(req.headers(), req.uri().query());
    let (raw_remote, xff_remote) = extract_remote_addrs(req.headers());

    let cgi_secret = req
        .headers()
        .get("x-dsm-cgi-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let cgi_attempted = req
        .headers()
        .get("x-dsm-cgi-attempted")
        .and_then(|v| v.to_str().ok())
        == Some("1");
    let cgi_verified_user = if verify_cgi_ipc_secret(cgi_secret) {
        req.headers()
            .get("x-dsm-cgi-user")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    } else {
        None
    };

    match verify_dsm_admin_session(cookie, token, raw_remote, xff_remote, cgi_verified_user).await {
        Ok(_user) => next.run(req).await,
        Err(AuthError::NeedCgiFallback) if !cgi_attempted => (
            StatusCode::UNAUTHORIZED,
            [
                ("Content-Type", "application/json; charset=utf-8"),
                ("X-Verge-Retry-CGI-Auth", "1"),
            ],
            Body::from(
                serde_json::json!({
                    "ok": false,
                    "error": { "code": "DSM_AUTH_RETRY_CGI", "detail": "Retry via CGI context" }
                })
                .to_string(),
            ),
        )
            .into_response(),
        Err(AuthError::NeedCgiFallback) => (
            StatusCode::UNAUTHORIZED,
            [("Content-Type", "application/json; charset=utf-8")],
            Body::from(
                serde_json::json!({
                    "ok": false,
                    "error": { "code": "DSM_AUTH_REQUIRED", "detail": "Not logged into Synology DSM" }
                })
                .to_string(),
            ),
        )
            .into_response(),
        Err(AuthError::Denied(reason)) => (
            StatusCode::UNAUTHORIZED,
            [("Content-Type", "application/json; charset=utf-8")],
            Body::from(
                serde_json::json!({
                    "ok": false,
                    "error": { "code": "DSM_AUTH_REQUIRED", "detail": reason }
                })
                .to_string(),
            ),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dsm_usernames_strictly() {
        assert!(is_valid_username("admin"));
        assert!(is_valid_username("chris_nas-01"));
        assert!(!is_valid_username(""));
        assert!(!is_valid_username("root; rm -rf /"));
        assert!(!is_valid_username("Content-Type: text/plain"));
    }

    #[test]
    fn extracts_syno_token_from_header_or_query() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            extract_syno_token(&headers, Some("foo=1&SynoToken=abc123xyz&bar=2")),
            "abc123xyz"
        );
        headers.insert("x-syno-token", "hdr_tok".parse().unwrap());
        assert_eq!(
            extract_syno_token(&headers, Some("SynoToken=abc123xyz")),
            "hdr_tok"
        );
    }

    #[test]
    fn verifies_cgi_ipc_secret_constant_time() {
        let s = init_cgi_ipc_secret();
        assert!(verify_cgi_ipc_secret(&s));
        assert!(!verify_cgi_ipc_secret(""));
        assert!(!verify_cgi_ipc_secret("wrong-secret"));
    }
}
