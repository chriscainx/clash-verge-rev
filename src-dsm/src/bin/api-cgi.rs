//! Ultra-lightweight pure-std CGI gateway (`/webman/3rdparty/clash-verge/api.cgi`).
//! Forwards DSM webman HTTP requests over the package's local Unix Domain Socket (`verge.sock`)
//! using HTTP/1.0 (preventing chunked transfer framing in CGI stdout) with zero async runtime overhead.
//! On 60s session cache hits, zero subprocesses are spawned; on cache miss, if the lowered-privilege
//! package daemon requests native CGI auth (`X-Verge-Retry-CGI-Auth: 1`), `api.cgi` executes
//! `/usr/syno/synoman/webman/modules/authenticate.cgi` directly in DSM `synoscgi`'s native CGI environment
//! and attests the result via `.cgi-ipc.secret` (`0640` `<package>:http`).

use std::env;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::Duration;

#[cfg(unix)]
const DEFAULT_SOCK_PATH: &str = "/var/packages/clash-verge/var/verge.sock";
#[cfg(unix)]
const DEFAULT_SECRET_PATH: &str = "/var/packages/clash-verge/var/.cgi-ipc.secret";
#[cfg(unix)]
const DSM_AUTH_CGI: &str = "/usr/syno/synoman/webman/modules/authenticate.cgi";

fn emit_cgi_error(status: u16, reason: &str, detail: &str) {
    let escaped = detail
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
        .replace('\r', "");
    let body = format!(
        "{{\"ok\":false,\"error\":{{\"code\":\"CGI_GATEWAY_ERROR\",\"detail\":\"{escaped}\"}}}}"
    );
    let out = io::stdout();
    let mut lock = out.lock();
    let _ = write!(
        lock,
        "Status: {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = lock.flush();
}

fn sanitize_header_val(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect()
}

fn read_request_body() -> io::Result<Vec<u8>> {
    let len = env::var("CONTENT_LENGTH")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if len == 0 {
        return Ok(Vec::new());
    }
    let capped = len.min(64 * 1024 * 1024);
    let mut buf = Vec::with_capacity(capped);
    io::stdin().take(capped as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(unix)]
fn run_native_cgi_auth() -> Option<String> {
    use std::{path::Path, process::Command};
    if !Path::new(DSM_AUTH_CGI).exists() {
        return None;
    }

    // Try with X-Forwarded-For real client IP first (when behind DSM reverse proxy / HTTPS portal),
    // then fall back to inherited REMOTE_ADDR.
    let xff_ip = env::var("HTTP_X_FORWARDED_FOR")
        .ok()
        .and_then(|v| v.split(',').next().map(|s| s.trim().to_owned()))
        .filter(|s| !s.is_empty());

    let parse_user = |stdout: &[u8]| -> Option<String> {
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
    };

    if let Some(real_ip) = xff_ip
        && let Ok(out) = Command::new(DSM_AUTH_CGI)
            .env("REMOTE_ADDR", &real_ip)
            .output()
        && out.status.success()
        && let Some(u) = parse_user(&out.stdout)
    {
        return Some(u);
    }

    let out = Command::new(DSM_AUTH_CGI).output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_user(&out.stdout)
}

struct DaemonResponse {
    status_rest: String,
    headers: Vec<String>,
    #[cfg_attr(not(unix), allow(dead_code))]
    retry_cgi_auth: bool,
    reader: Box<dyn Read>,
}

fn send_once<S: Read + Write + 'static>(
    mut stream: S,
    body: &[u8],
    cgi_auth: Option<(&str, Option<&str>)>,
) -> io::Result<DaemonResponse> {
    let method = env::var("REQUEST_METHOD").unwrap_or_else(|_| "GET".to_owned());
    let path_info = env::var("PATH_INFO").unwrap_or_else(|_| "/health".to_owned());
    let path = if path_info.starts_with('/') {
        path_info
    } else {
        format!("/{path_info}")
    };
    let query = env::var("QUERY_STRING").unwrap_or_default();
    let uri = if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    };

    let content_type = env::var("CONTENT_TYPE").unwrap_or_default();
    let cookie = env::var("HTTP_COOKIE").unwrap_or_default();
    let syno_token = env::var("HTTP_X_SYNO_TOKEN").unwrap_or_default();
    let remote_addr = env::var("REMOTE_ADDR").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let xff = env::var("HTTP_X_FORWARDED_FOR").unwrap_or_default();

    let mut req_head = String::with_capacity(640);
    req_head.push_str(&format!(
        "{method} {uri} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n"
    ));
    if !content_type.is_empty() {
        req_head.push_str(&format!(
            "Content-Type: {}\r\n",
            sanitize_header_val(&content_type)
        ));
    }
    req_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    if !cookie.is_empty() {
        req_head.push_str(&format!(
            "X-DSM-Cookie: {}\r\n",
            sanitize_header_val(&cookie)
        ));
    }
    if !syno_token.is_empty() {
        req_head.push_str(&format!(
            "X-SYNO-TOKEN: {}\r\n",
            sanitize_header_val(&syno_token)
        ));
    }
    if !remote_addr.is_empty() {
        req_head.push_str(&format!(
            "X-DSM-Remote-Addr: {}\r\n",
            sanitize_header_val(&remote_addr)
        ));
    }
    if !xff.is_empty() {
        req_head.push_str(&format!(
            "X-DSM-Forwarded-For: {}\r\n",
            sanitize_header_val(&xff)
        ));
    }
    if let Some((secret, maybe_user)) = cgi_auth {
        req_head.push_str("X-DSM-CGI-Attempted: 1\r\n");
        if !secret.is_empty() {
            req_head.push_str(&format!(
                "X-DSM-CGI-Secret: {}\r\n",
                sanitize_header_val(secret)
            ));
        }
        if let Some(user) = maybe_user {
            req_head.push_str(&format!(
                "X-DSM-CGI-User: {}\r\n",
                sanitize_header_val(user)
            ));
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
        status_rest,
        headers,
        retry_cgi_auth,
        reader: Box::new(reader),
    })
}

fn write_cgi_stdout(mut resp: DaemonResponse) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    write!(out, "Status: {}\r\n", resp.status_rest)?;
    for h in &resp.headers {
        out.write_all(h.as_bytes())?;
    }
    out.write_all(b"\r\n")?;
    io::copy(&mut resp.reader, &mut out)?;
    out.flush()
}

fn main() {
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
        let sock_path =
            env::var("VERGE_SOCKET_PATH").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_owned());
        let connect = || -> io::Result<UnixStream> {
            let s = UnixStream::connect(&sock_path)?;
            let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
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

        match send_once(first_stream, &body, None) {
            Ok(resp) if resp.retry_cgi_auth => {
                let secret_path = env::var("VERGE_CGI_SECRET_PATH")
                    .unwrap_or_else(|_| DEFAULT_SECRET_PATH.to_owned());
                let secret = std::fs::read_to_string(secret_path)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let user = run_native_cgi_auth();
                match connect().and_then(|s| send_once(s, &body, Some((&secret, user.as_deref())))) {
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
                let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                match send_once(stream, &body, None).and_then(write_cgi_stdout) {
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
