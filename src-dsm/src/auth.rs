use axum::{
    body::Body,
    extract::{ConnectInfo, Request},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
    time::{Duration, Instant},
};

const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);
const DSM_AUTH_CGI: &str = "/usr/syno/synoman/webman/modules/authenticate.cgi";

/// Kernel-verified Unix Domain Socket peer credentials (`SO_PEERCRED`).
#[derive(Clone, Copy, Debug)]
pub struct PeerCredExt {
    pub uid: u32,
    pub gid: u32,
}

#[cfg(unix)]
pub struct PeerCredUnixListener {
    pub inner: tokio::net::UnixListener,
}

#[cfg(unix)]
impl axum::serve::Listener for PeerCredUnixListener {
    type Io = tokio::net::UnixStream;
    type Addr = PeerCredExt;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, _addr)) => {
                    let cred = stream
                        .peer_cred()
                        .map(|c| PeerCredExt {
                            uid: c.uid(),
                            gid: c.gid(),
                        })
                        .unwrap_or(PeerCredExt {
                            uid: u32::MAX,
                            gid: u32::MAX,
                        });
                    return (stream, cred);
                }
                Err(err) => {
                    eprintln!("[verge-dsm-daemon] Unix accept error: {err}");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(PeerCredExt { uid: 0, gid: 0 })
    }
}

#[cfg(unix)]
impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, PeerCredUnixListener>> for PeerCredExt {
    fn connect_info(stream: axum::serve::IncomingStream<'_, PeerCredUnixListener>) -> Self {
        *stream.remote_addr()
    }
}

struct CachedSession {
    username: String,
    verified_at: Instant,
}

static SESSION_CACHE: LazyLock<Mutex<HashMap<[u8; 32], CachedSession>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

static CGI_IPC_SECRET: LazyLock<RwLock<Option<String>>> = LazyLock::new(|| RwLock::new(None));

#[cfg(unix)]
struct TrustedGatewayIds {
    uids: HashSet<u32>,
    gids: HashSet<u32>,
}

#[cfg(unix)]
static TRUSTED_GATEWAY_IDS: LazyLock<TrustedGatewayIds> = LazyLock::new(|| {
    let mut uids = HashSet::new();
    let mut gids = HashSet::new();
    uids.insert(0);
    gids.insert(0);
    // SAFETY: geteuid/getegid are thread-safe read-only syscalls.
    let self_uid = unsafe { libc::geteuid() };
    let self_gid = unsafe { libc::getegid() };
    uids.insert(self_uid);
    gids.insert(self_gid);

    // Parse /etc/passwd and /etc/group directly (avoids musl NSS dependencies) for DSM's web users
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut parts = line.split(':');
            let Some(name) = parts.next() else { continue };
            let _pw = parts.next();
            let uid = parts.next().and_then(|s| s.parse::<u32>().ok());
            let gid = parts.next().and_then(|s| s.parse::<u32>().ok());
            if matches!(name, "http" | "system" | "clash-verge" | "sc-clash-verge") {
                if let Some(u) = uid {
                    uids.insert(u);
                }
                if let Some(g) = gid {
                    gids.insert(g);
                }
            }
        }
    }
    if let Ok(group) = std::fs::read_to_string("/etc/group") {
        for line in group.lines() {
            let mut parts = line.split(':');
            let Some(name) = parts.next() else { continue };
            let _pw = parts.next();
            let gid = parts.next().and_then(|s| s.parse::<u32>().ok());
            if matches!(name, "http" | "system" | "clash-verge")
                && let Some(g) = gid
            {
                gids.insert(g);
            }
        }
    }

    TrustedGatewayIds { uids, gids }
});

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
    let diff = candidate
        .as_bytes()
        .iter()
        .zip(expected.as_bytes().iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    diff == 0
}

fn is_trusted_cgi_caller(peer: Option<PeerCredExt>, cgi_secret: &str) -> bool {
    if verify_cgi_ipc_secret(cgi_secret) {
        return true;
    }
    #[cfg(unix)]
    if let Some(p) = peer {
        return TRUSTED_GATEWAY_IDS.uids.contains(&p.uid) || TRUSTED_GATEWAY_IDS.gids.contains(&p.gid);
    }
    false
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

fn is_admin_in_etc_files(username: &str) -> bool {
    if let Ok(groups) = std::fs::read_to_string("/etc/group") {
        for line in groups.lines() {
            let mut parts = line.split(':');
            let Some(gname) = parts.next() else { continue };
            let _pw = parts.next();
            let gid = parts.next().unwrap_or("");
            let members = parts.next().unwrap_or("");
            if (gname == "administrators" || gname == "root" || gid == "101" || gid == "0")
                && members.split(',').map(str::trim).any(|m| m == username)
            {
                return true;
            }
        }
    }
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut parts = line.split(':');
            let Some(uname) = parts.next() else { continue };
            if uname != username {
                continue;
            }
            let _pw = parts.next();
            let _uid = parts.next();
            let gid = parts.next().unwrap_or("");
            if gid == "101" || gid == "0" {
                return true;
            }
        }
    }
    false
}

async fn check_dsm_admin_group(username: &str) -> Result<(), &'static str> {
    if is_admin_in_etc_files(username) {
        return Ok(());
    }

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
    let is_admin = groups_str.split_whitespace().any(|gid| gid == "101" || gid == "0");

    if is_admin {
        Ok(())
    } else {
        Err("DSM user is not in the administrators group")
    }
}

async fn run_authenticate_cgi_once(cookie: &str, syno_token: &str, remote_addr: &str) -> Option<String> {
    use std::process::Stdio;
    let mut cmd = tokio::process::Command::new(DSM_AUTH_CGI);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/syno/bin:/usr/syno/sbin")
        .env("REQUEST_METHOD", "GET")
        .env("HTTP_COOKIE", cookie)
        .env("REMOTE_ADDR", remote_addr)
        .stdin(Stdio::null())
        .stderr(Stdio::null());

    if !syno_token.is_empty() {
        cmd.env("HTTP_X_SYNO_TOKEN", syno_token)
            .env("QUERY_STRING", format!("SynoToken={syno_token}"));
    } else {
        cmd.env("QUERY_STRING", "");
    }

    let output = tokio::time::timeout(Duration::from_secs(2), cmd.output())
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

pub enum AuthError {
    NeedCgiFallback,
    Denied(&'static str),
}

pub async fn verify_dsm_admin_session(
    cookie: String,
    syno_token: String,
    raw_remote: String,
    xff_remote: Option<String>,
    cgi_attempted: bool,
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

    if let Some(cgi_user) = cgi_verified_user {
        if !is_valid_username(&cgi_user) {
            return Err(AuthError::Denied("Not logged into Synology DSM"));
        }
        check_dsm_admin_group(&cgi_user).await.map_err(AuthError::Denied)?;
        SESSION_CACHE.lock().insert(
            key,
            CachedSession {
                username: cgi_user.clone(),
                verified_at: Instant::now(),
            },
        );
        return Ok(cgi_user);
    }

    if !cgi_attempted && CGI_IPC_SECRET.read().is_some() {
        return Err(AuthError::NeedCgiFallback);
    }

    let mut resolved = None;
    if let Some(ref xff) = xff_remote {
        resolved = run_authenticate_cgi_once(&cookie, &syno_token, xff).await;
    }
    if resolved.is_none() {
        resolved = run_authenticate_cgi_once(&cookie, &syno_token, &raw_remote).await;
    }

    let Some(username) = resolved else {
        return Err(AuthError::Denied("Not logged into Synology DSM"));
    };

    check_dsm_admin_group(&username).await.map_err(AuthError::Denied)?;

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

    let peer_cred = req.extensions().get::<ConnectInfo<PeerCredExt>>().map(|ci| ci.0);
    let cgi_secret = req
        .headers()
        .get("x-dsm-cgi-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let cgi_attempted = req.headers().get("x-dsm-cgi-attempted").and_then(|v| v.to_str().ok()) == Some("1");
    let cgi_verified_user = if is_trusted_cgi_caller(peer_cred, cgi_secret) {
        req.headers()
            .get("x-dsm-cgi-user")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    } else {
        None
    };

    match verify_dsm_admin_session(cookie, token, raw_remote, xff_remote, cgi_attempted, cgi_verified_user).await {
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
        assert_eq!(extract_syno_token(&headers, Some("SynoToken=abc123xyz")), "hdr_tok");
    }

    #[test]
    fn verifies_cgi_ipc_secret_and_peer_cred() {
        let s = init_cgi_ipc_secret();
        assert!(verify_cgi_ipc_secret(&s));
        assert!(!verify_cgi_ipc_secret(""));
        assert!(!verify_cgi_ipc_secret("wrong-secret"));
        #[cfg(unix)]
        {
            let self_uid = unsafe { libc::geteuid() };
            let self_gid = unsafe { libc::getegid() };
            assert!(is_trusted_cgi_caller(
                Some(PeerCredExt {
                    uid: self_uid,
                    gid: self_gid
                }),
                ""
            ));
            assert!(!is_trusted_cgi_caller(
                Some(PeerCredExt {
                    uid: 999_991,
                    gid: 999_991
                }),
                ""
            ));
        }
    }
}
