//! Ultra-lightweight pure-std CGI gateway (`/webman/3rdparty/clash-verge/api.cgi`).
//!
//! Key Synology DSM 7.2+ hardening:
//! 1. Supports query-parameter routing (`./api.cgi?_p=%2Finvoke%2F...&SynoToken=...`) so DSM's
//!    default `/webman/3rdparty/<pkg>/*.cgi` nginx rule matches 100% of requests without requiring
//!    a custom `PATH_INFO` mustache template, while retaining `PATH_INFO` fallback.
//! 2. Preserves inner `%XX` percent-encoding on proxy/group/provider subpaths (Chinese, emoji,
//!    spaces, pipes, slashes) and strips `SynoToken` from downstream forwarded query strings.
//! 3. Executes `/usr/syno/synoman/webman/modules/authenticate.cgi` inside DSM `synoscgi`'s native
//!    CGI environment with sanitized `REQUEST_METHOD=GET`, removed `CONTENT_LENGTH`/`CONTENT_TYPE`,
//!    `QUERY_STRING=SynoToken=...`, `Stdio::null()`, and a hard 3-second timeout.
//! 4. Wraps >=400 HTTP statuses as `Status: 200 OK` + `X-Verge-Status: <code>` so DSM nginx's
//!    `error_page` interception never swaps JSON responses for Synology HTML error pages.
//! 5. Drains unread CGI `stdin` before early error responses so nginx never resets the connection.

use std::env;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
const DEFAULT_SOCK_PATH: &str = "/var/packages/clash-verge/var/verge.sock";
#[cfg(unix)]
const DEFAULT_SECRET_PATH: &str = "/var/packages/clash-verge/var/.cgi-ipc.secret";
#[cfg(unix)]
const DEFAULT_AUTH_LOG_PATH: &str = "/var/packages/clash-verge/var/api-auth.log";
#[cfg(unix)]
const DSM_AUTH_CGI: &str = "/usr/syno/synoman/webman/modules/authenticate.cgi";

static STDIN_CONSUMED: AtomicBool = AtomicBool::new(false);

fn drain_unread_stdin() {
    if STDIN_CONSUMED.swap(true, Ordering::SeqCst) {
        return;
    }
    let len = env::var("CONTENT_LENGTH")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if len > 0 && len <= 64 * 1024 * 1024 {
        let _ = io::copy(&mut io::stdin().lock().take(len), &mut io::sink());
    }
}

fn emit_cgi_error(status: u16, _reason: &str, detail: &str) {
    drain_unread_stdin();
    let escaped = detail
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
        .replace('\r', "");
    let body = format!("{{\"ok\":false,\"error\":{{\"code\":\"CGI_GATEWAY_ERROR\",\"detail\":\"{escaped}\"}}}}");
    let out = io::stdout();
    let mut lock = out.lock();
    let _ = write!(
        lock,
        "Status: 200 OK\r\nX-Verge-Status: {status}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = lock.flush();
}

fn sanitize_header_val(raw: &str) -> String {
    raw.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn ensure_encoded_uri_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len() + 16);
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' && i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() {
            out.push('%');
            out.push(bytes[i + 1] as char);
            out.push(bytes[i + 2] as char);
            i += 3;
            continue;
        }
        let is_safe_pchar = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'/' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\''
                    | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@'
            );
        if is_safe_pchar {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        i += 1;
    }
    if out.starts_with('/') {
        out
    } else {
        format!("/{out}")
    }
}

struct ParsedCgiTarget {
    uri: String,
    syno_token: String,
}

fn resolve_target_from_env() -> ParsedCgiTarget {
    let raw_query = env::var("QUERY_STRING").unwrap_or_default();
    let header_token = env::var("HTTP_X_SYNO_TOKEN").unwrap_or_default();

    let mut route_from_query: Option<String> = None;
    let mut query_token: Option<String> = None;
    let mut forwarded_pairs: Vec<&str> = Vec::new();

    for pair in raw_query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == "_p" {
            let decoded = percent_decode_form(v);
            if !decoded.is_empty() {
                route_from_query = Some(decoded);
            }
            continue;
        }
        if k == "SynoToken" {
            if !v.is_empty() && query_token.is_none() {
                query_token = Some(percent_decode_form(v));
            }
            continue;
        }
        forwarded_pairs.push(pair);
    }

    let raw_path = route_from_query
        .or_else(|| env::var("PATH_INFO").ok().filter(|p| !p.is_empty()))
        .unwrap_or_else(|| "/health".to_owned());
    let path = ensure_encoded_uri_path(&raw_path);

    let forwarded_query = forwarded_pairs.join("&");
    let uri = if forwarded_query.is_empty() {
        path
    } else {
        format!("{path}?{forwarded_query}")
    };

    let syno_token = if !header_token.trim().is_empty() {
        header_token.trim().to_owned()
    } else {
        query_token.unwrap_or_default()
    };

    ParsedCgiTarget { uri, syno_token }
}

fn read_request_body() -> io::Result<Vec<u8>> {
    STDIN_CONSUMED.store(true, Ordering::SeqCst);
    let len = env::var("CONTENT_LENGTH")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if len == 0 {
        return Ok(Vec::new());
    }
    let capped = len.min(64 * 1024 * 1024);
    let mut buf = Vec::with_capacity(capped);
    io::stdin().lock().take(capped as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(unix)]
fn parse_authenticated_username(stdout: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stdout);
    let user = text
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && !l.contains(':'))?;
    if !user.is_empty()
        && user.len() <= 128
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
    {
        Some(user.to_owned())
    } else {
        None
    }
}

#[cfg(unix)]
fn exec_auth_cgi_once(remote_override: Option<&str>, syno_token: &str) -> Result<Option<String>, i32> {
    use std::process::{Command, Stdio};
    use std::thread;

    let mut cmd = Command::new(DSM_AUTH_CGI);
    cmd.env("REQUEST_METHOD", "GET")
        .env_remove("CONTENT_LENGTH")
        .env_remove("CONTENT_TYPE")
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    if let Some(ip) = remote_override {
        cmd.env("REMOTE_ADDR", ip);
    }
    if !syno_token.is_empty() {
        cmd.env("HTTP_X_SYNO_TOKEN", syno_token)
            .env("QUERY_STRING", format!("SynoToken={syno_token}"));
    } else {
        cmd.env("QUERY_STRING", "");
    }

    let mut child = cmd.spawn().map_err(|_| -1)?;
    let deadline = Instant::now() + Duration::from_millis(3000);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = Vec::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_end(&mut out);
                }
                if status.success() {
                    return Ok(parse_authenticated_username(&out));
                }
                return Err(status.code().unwrap_or(-2));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(-124);
                }
                thread::sleep(Duration::from_millis(12));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(-3);
            }
        }
    }
}

#[cfg(unix)]
fn log_sanitized_auth_failure(last_code: i32, has_token: bool) {
    use std::fs::OpenOptions;
    let cookie = env::var("HTTP_COOKIE").unwrap_or_default();
    let has_id = cookie.split(';').any(|p| p.trim_start().starts_with("id="));
    let remote = env::var("REMOTE_ADDR").unwrap_or_else(|_| "-".to_owned());
    let xff = env::var("HTTP_X_FORWARDED_FOR").unwrap_or_else(|_| "-".to_owned());
    let line = format!(
        "[api.cgi] auth_miss code={last_code} has_id_cookie={has_id} has_syno_token={has_token} remote={remote} xff={xff}\n"
    );
    let path = env::var("VERGE_AUTH_LOG_PATH").unwrap_or_else(|_| DEFAULT_AUTH_LOG_PATH.to_owned());
    if let Ok(meta) = std::fs::metadata(&path)
        && meta.len() > 128 * 1024
    {
        let _ = std::fs::remove_file(&path);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line.as_bytes());
    }
}

#[cfg(unix)]
fn run_native_cgi_auth(syno_token: &str) -> Option<String> {
    if !std::path::Path::new(DSM_AUTH_CGI).exists() {
        return None;
    }

    let raw_remote = env::var("REMOTE_ADDR").unwrap_or_default();
    let xff_ip = env::var("HTTP_X_FORWARDED_FOR")
        .ok()
        .and_then(|v| v.split(',').next().map(|s| s.trim().to_owned()))
        .filter(|s| !s.is_empty() && *s != raw_remote);

    let mut last_code = 0;
    if let Some(ref real_ip) = xff_ip {
        match exec_auth_cgi_once(Some(real_ip), syno_token) {
            Ok(Some(user)) => return Some(user),
            Ok(None) => last_code = 0,
            Err(code) => last_code = code,
        }
    }

    match exec_auth_cgi_once(None, syno_token) {
        Ok(Some(user)) => return Some(user),
        Ok(None) => {}
        Err(code) => last_code = code,
    }

    log_sanitized_auth_failure(last_code, !syno_token.is_empty());
    None
}

struct DaemonResponse {
    status_code: u16,
    status_rest: String,
    headers: Vec<String>,
    #[cfg_attr(not(unix), allow(dead_code))]
    retry_cgi_auth: bool,
    reader: Box<dyn Read>,
}

fn send_once<S: Read + Write + 'static>(
    mut stream: S,
    target: &ParsedCgiTarget,
    body: &[u8],
    cgi_auth: Option<(&str, Option<&str>)>,
) -> io::Result<DaemonResponse> {
    let method = env::var("REQUEST_METHOD").unwrap_or_else(|_| "GET".to_owned());
    let content_type = env::var("CONTENT_TYPE").unwrap_or_default();
    let cookie = env::var("HTTP_COOKIE").unwrap_or_default();
    let remote_addr = env::var("REMOTE_ADDR").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let xff = env::var("HTTP_X_FORWARDED_FOR").unwrap_or_default();

    let mut req_head = String::with_capacity(640);
    req_head.push_str(&format!(
        "{method} {} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n",
        target.uri
    ));
    if !content_type.is_empty() {
        req_head.push_str(&format!("Content-Type: {}\r\n", sanitize_header_val(&content_type)));
    }
    req_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    if !cookie.is_empty() {
        req_head.push_str(&format!("X-DSM-Cookie: {}\r\n", sanitize_header_val(&cookie)));
    }
    if !target.syno_token.is_empty() {
        req_head.push_str(&format!(
            "X-SYNO-TOKEN: {}\r\n",
            sanitize_header_val(&target.syno_token)
        ));
    }
    if !remote_addr.is_empty() {
        req_head.push_str(&format!("X-DSM-Remote-Addr: {}\r\n", sanitize_header_val(&remote_addr)));
    }
    if !xff.is_empty() {
        req_head.push_str(&format!("X-DSM-Forwarded-For: {}\r\n", sanitize_header_val(&xff)));
    }
    if let Some((secret, maybe_user)) = cgi_auth {
        req_head.push_str("X-DSM-CGI-Attempted: 1\r\n");
        if !secret.is_empty() {
            req_head.push_str(&format!("X-DSM-CGI-Secret: {}\r\n", sanitize_header_val(secret)));
        }
        if let Some(user) = maybe_user {
            req_head.push_str(&format!("X-DSM-CGI-User: {}\r\n", sanitize_header_val(user)));
        }
    }
    req_head.push_str("\r\n");

    stream.write_all(req_head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Empty response from verge-dsm-daemon",
        ));
    }

    let status_rest = status_line
        .trim_end()
        .split_once(' ')
        .map(|(_, rest)| rest)
        .unwrap_or("200 OK")
        .to_owned();
    let status_code = status_rest
        .split_whitespace()
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(200);

    let mut headers = Vec::new();
    let mut retry_cgi_auth = false;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") || lower.starts_with("connection:") {
            continue;
        }
        if lower.starts_with("x-verge-retry-cgi-auth:") {
            retry_cgi_auth = true;
            continue;
        }
        headers.push(line);
    }

    Ok(DaemonResponse {
        status_code,
        status_rest,
        headers,
        retry_cgi_auth,
        reader: Box::new(reader),
    })
}

fn write_cgi_stdout(mut resp: DaemonResponse) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if resp.status_code >= 400 {
        write!(out, "Status: 200 OK\r\nX-Verge-Status: {}\r\n", resp.status_code)?;
    } else {
        write!(out, "Status: {}\r\n", resp.status_rest)?;
    }
    for h in &resp.headers {
        out.write_all(h.as_bytes())?;
    }
    out.write_all(b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n")?;
    io::copy(&mut resp.reader, &mut out)?;
    out.flush()
}

fn main() {
    let target = resolve_target_from_env();
    let body = match read_request_body() {
        Ok(b) => b,
        Err(err) => {
            emit_cgi_error(400, "Bad Request", &format!("Failed reading CGI stdin: {err}"));
            return;
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let sock_path = env::var("VERGE_SOCKET_PATH").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_owned());
        let connect = || -> io::Result<UnixStream> {
            let s = UnixStream::connect(&sock_path)?;
            let _ = s.set_read_timeout(Some(Duration::from_secs(45)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(20)));
            Ok(s)
        };

        let first_stream = match connect() {
            Ok(s) => s,
            Err(err) => {
                emit_cgi_error(
                    503,
                    "Service Unavailable",
                    &format!("Clash Verge daemon is not running ({sock_path}): {err}"),
                );
                return;
            }
        };

        match send_once(first_stream, &target, &body, None) {
            Ok(resp) if resp.retry_cgi_auth => {
                let secret_path = env::var("VERGE_CGI_SECRET_PATH").unwrap_or_else(|_| DEFAULT_SECRET_PATH.to_owned());
                let secret = std::fs::read_to_string(secret_path)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let user = run_native_cgi_auth(&target.syno_token);
                match connect().and_then(|s| send_once(s, &target, &body, Some((&secret, user.as_deref())))) {
                    Ok(retry_resp) => {
                        if let Err(err) = write_cgi_stdout(retry_resp) {
                            emit_cgi_error(502, "Bad Gateway", &format!("CGI stdout error: {err}"));
                        }
                    }
                    Err(err) => {
                        emit_cgi_error(502, "Bad Gateway", &format!("Daemon retry IPC error: {err}"));
                    }
                }
            }
            Ok(resp) => {
                if let Err(err) = write_cgi_stdout(resp) {
                    emit_cgi_error(502, "Bad Gateway", &format!("CGI stdout error: {err}"));
                }
            }
            Err(err) => {
                emit_cgi_error(502, "Bad Gateway", &format!("Daemon IPC error: {err}"));
            }
        }
    }

    #[cfg(not(unix))]
    {
        use std::net::TcpStream;
        let addr = env::var("VERGE_DEV_TCP").unwrap_or_else(|_| "127.0.0.1:19099".to_owned());
        match TcpStream::connect(&addr) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(45)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
                match send_once(stream, &target, &body, None).and_then(write_cgi_stdout) {
                    Ok(()) => {}
                    Err(err) => {
                        emit_cgi_error(502, "Bad Gateway", &format!("Daemon TCP error: {err}"));
                    }
                }
            }
            Err(err) => {
                emit_cgi_error(
                    503,
                    "Service Unavailable",
                    &format!("Clash Verge dev daemon unreachable ({addr}): {err}"),
                );
            }
        }
    }
}
