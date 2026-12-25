pub mod auth;
pub mod commands;
pub mod mihomo;
pub mod state;

use crate::{auth::dsm_auth_middleware, commands::dispatch_command, state::AppState};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path as AxumPath, Query, State},
    http::{Method, StatusCode, Uri, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use clash_verge_profile::PrfOption;
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};
use std::{
    collections::HashMap,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/invoke/{cmd}", post(handle_invoke))
        .route("/events", get(handle_events))
        .route("/runtime-snapshot", get(handle_runtime_snapshot))
        .route("/mihomo/{*path}", any(handle_mihomo_proxy))
        .route("/proxy-fetch", post(handle_proxy_fetch))
        .route("/backup/upload", post(handle_backup_upload))
        .route("/backup/export", get(handle_backup_export))
        .route("/icon/upload", post(handle_icon_upload))
        .route("/file", get(handle_serve_file))
        .route("/file/text", get(handle_read_text_file))
        .route("/file/exists", get(handle_file_exists))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(middleware::from_fn(dsm_auth_middleware))
        .with_state(state)
}

/// Preserves valid `%XX` escapes while percent-encoding any raw UTF-8, whitespace,
/// or unsafe URI bytes (`|`, `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `}`) so `http::Uri`
/// never fails on proxy/group/provider names containing Chinese, emoji, spaces, or pipes.
pub fn ensure_encoded_uri_path(raw: &str) -> String {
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

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<JsonValue> {
    Json(json!({
        "ok": true,
        "coreRunning": state.mihomo.telemetry.is_running(),
        "mixedPort": state.current_mixed_port().await,
    }))
}

async fn handle_invoke(
    State(state): State<Arc<AppState>>,
    AxumPath(cmd): AxumPath<String>,
    body: Bytes,
) -> impl IntoResponse {
    let args: JsonValue = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| json!({}))
    };

    let resp = dispatch_command(&state, &cmd, args).await;
    let status = if resp.ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(resp))
}

#[derive(Deserialize, Default)]
struct EventsQuery {
    since: Option<u64>,
}

async fn handle_events(State(state): State<Arc<AppState>>, Query(q): Query<EventsQuery>) -> Json<JsonValue> {
    let (seq, events) = state.events.since(q.since.unwrap_or(0));
    Json(json!({
        "seq": seq,
        "events": events,
    }))
}

#[derive(Deserialize, Default)]
struct SnapshotQuery {
    conns: Option<u8>,
    logs: Option<u8>,
    log_since: Option<u64>,
}

async fn handle_runtime_snapshot(
    State(state): State<Arc<AppState>>,
    Query(q): Query<SnapshotQuery>,
) -> Json<JsonValue> {
    let traffic = state.mihomo.telemetry.traffic_snapshot();
    let memory = state.mihomo.telemetry.memory_snapshot();

    let need_conns = q.conns.unwrap_or(0) == 1;
    let (connections, connections_count) = if state.mihomo.telemetry.is_running() {
        match state.mihomo.client.get_json("/connections").await {
            Ok(val) => {
                let count = val.get("connections").and_then(JsonValue::as_array).map_or(0, Vec::len);
                if need_conns { (Some(val), count) } else { (None, count) }
            }
            Err(_) => (None, 0),
        }
    } else {
        (None, 0)
    };

    let (log_seq, logs) = if q.logs.unwrap_or(0) == 1 {
        state.mihomo.telemetry.logs_since(q.log_since.unwrap_or(0))
    } else {
        (state.mihomo.telemetry.current_log_seq(), Vec::new())
    };

    Json(json!({
        "traffic": traffic,
        "memory": memory,
        "connections": connections,
        "connectionsCount": connections_count,
        "logSeq": log_seq,
        "logs": logs,
    }))
}

async fn handle_mihomo_proxy(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    // CRITICAL: Extract raw percent-encoded subpath from `uri.path()` rather than `AxumPath<String>`,
    // because `AxumPath` decodes `%XX` into raw UTF-8 / spaces / `|` which `http::Uri` rejects!
    let raw_subpath = uri
        .path()
        .strip_prefix("/mihomo")
        .filter(|p| !p.is_empty())
        .unwrap_or("/");
    let safe_path = ensure_encoded_uri_path(raw_subpath);
    let target = match uri.query() {
        Some(qs) if !qs.is_empty() => format!("{safe_path}?{qs}"),
        _ => safe_path,
    };
    let req_body = if body.is_empty() { None } else { Some(body) };

    match state.mihomo.client.request_bytes(method, &target, req_body).await {
        Ok((status, resp_bytes)) => (
            status,
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            Body::from(resp_bytes),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            Body::from(
                json!({
                    "message": format!("Mihomo core unreachable: {err:#}")
                })
                .to_string(),
            ),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ProxyFetchPayload {
    url: String,
    method: Option<String>,
    headers: Option<HashMap<String, String>>,
    #[serde(rename = "timeoutMs")]
    timeout_ms: Option<u64>,
}

async fn handle_proxy_fetch(State(state): State<Arc<AppState>>, Json(req): Json<ProxyFetchPayload>) -> Response {
    let parsed = match url::Url::parse(&req.url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Only http/https external URLs are permitted" })),
            )
                .into_response();
        }
    };

    if let Some(host) = parsed.host_str()
        && (host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1")
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Loopback URLs are disallowed in proxy-fetch" })),
        )
            .into_response();
    }

    let timeout_secs = req.timeout_ms.map(|ms| (ms / 1000).clamp(2, 30)).unwrap_or(10);
    let mut opt = PrfOption::default();
    opt.self_proxy = Some(true);
    opt.timeout_seconds = Some(timeout_secs);

    let Ok(client) = state.build_http_client(Some(&opt)).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let method = req
        .method
        .as_deref()
        .and_then(|m| reqwest::Method::from_bytes(m.as_bytes()).ok())
        .unwrap_or(reqwest::Method::GET);

    let mut builder = client.request(method, parsed);
    if let Some(hdrs) = req.headers {
        for (k, v) in hdrs {
            builder = builder.header(&k, &v);
        }
    }

    match builder.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let mut out_headers = HashMap::new();
            if let Some(ct) = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
            {
                out_headers.insert("content-type".to_owned(), ct.to_owned());
            }
            let text = resp.text().await.unwrap_or_default();
            Json(json!({
                "status": status,
                "headers": out_headers,
                "body": text,
            }))
            .into_response()
        }
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": err.to_string() }))).into_response(),
    }
}

#[derive(Deserialize, Default)]
struct UploadQuery {
    filename: Option<String>,
}

fn clean_name(raw: Option<&str>, fallback: &str) -> String {
    let base = raw
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or(fallback);
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    if cleaned.is_empty() {
        fallback.to_owned()
    } else {
        cleaned
    }
}

async fn handle_backup_upload(
    State(state): State<Arc<AppState>>,
    Query(q): Query<UploadQuery>,
    body: Bytes,
) -> Response {
    let fname = clean_name(q.filename.as_deref(), "uploaded-backup.zip");
    let dest = state.staging_dir().join(&fname);
    if let Err(err) = tokio::fs::write(&dest, &body).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    Json(json!({ "path": dest.to_string_lossy() })).into_response()
}

async fn handle_backup_export(State(state): State<Arc<AppState>>, Query(q): Query<UploadQuery>) -> Response {
    let fname = clean_name(q.filename.as_deref(), "");
    if fname.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let path = state.backups_dir().join(&fname);
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/zip".to_owned()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
            ],
            Body::from(bytes),
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_icon_upload(State(state): State<Arc<AppState>>, Query(q): Query<UploadQuery>, body: Bytes) -> Response {
    let fname = clean_name(q.filename.as_deref(), "custom-icon.png");
    let dest = state.staging_dir().join(&fname);
    if let Err(err) = tokio::fs::write(&dest, &body).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    Json(json!({ "path": dest.to_string_lossy() })).into_response()
}

#[derive(Deserialize, Default)]
struct FileQuery {
    path: Option<String>,
}

fn resolve_jailed_path(data_dir: &Path, raw: &str) -> Option<PathBuf> {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        data_dir.join(candidate)
    };

    for comp in joined.components() {
        if matches!(comp, Component::ParentDir) {
            return None;
        }
    }

    if !joined.starts_with(data_dir) {
        return None;
    }
    Some(joined)
}

async fn handle_serve_file(State(state): State<Arc<AppState>>, Query(q): Query<FileQuery>) -> Response {
    let Some(raw) = q.path.as_deref() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(target) = resolve_jailed_path(&state.data_dir, raw) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Ok(bytes) = tokio::fs::read(&target).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mime = match target
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "jpg" | "jpeg" => "image/jpeg",
        _ => "image/png",
    };
    (StatusCode::OK, [(header::CONTENT_TYPE, mime)], Body::from(bytes)).into_response()
}

async fn handle_read_text_file(State(state): State<Arc<AppState>>, Query(q): Query<FileQuery>) -> Response {
    let Some(raw) = q.path.as_deref() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(target) = resolve_jailed_path(&state.data_dir, raw) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    match tokio::fs::read_to_string(&target).await {
        Ok(text) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            text,
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_file_exists(State(state): State<Arc<AppState>>, Query(q): Query<FileQuery>) -> Json<JsonValue> {
    let exists = q
        .path
        .as_deref()
        .and_then(|raw| resolve_jailed_path(&state.data_dir, raw))
        .is_some_and(|p| p.exists());
    Json(json!({ "exists": exists }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_encoded_uri_path_preserves_percent_escapes_and_encodes_utf8_spaces_pipes() {
        let already = "/proxies/%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AFS01%2F02/delay";
        assert_eq!(ensure_encoded_uri_path(already), already);

        let raw = "/proxies/🇯🇵 日本S01 | IEPL/delay";
        let enc = ensure_encoded_uri_path(raw);
        assert!(!enc.contains(' '));
        assert!(!enc.contains('|'));
        assert!(enc.parse::<Uri>().is_ok(), "must parse as valid http::Uri: {enc}");
    }

    #[tokio::test]
    async fn bootstrap_creates_default_dsm_7897_and_executes_merge_and_script() -> anyhow::Result<()> {
        let tmp = std::env::temp_dir().join(format!("cvr-dsm-test-{}", nanoid::nanoid!(8)));
        let data_dir = tmp.join("var");
        let bin_dir = tmp.join("bin");
        tokio::fs::create_dir_all(&bin_dir).await?;

        let state = AppState::bootstrap(data_dir.clone(), bin_dir).await?;
        assert_eq!(state.current_mixed_port().await, 7897);

        let create_resp = dispatch_command(
            &state,
            "create_profile",
            json!({
                "item": { "type": "local", "name": "Test Sub", "desc": "unit test" },
                "fileData": "dns:\n  enable: true\n  listen: 0.0.0.0:53\nrouting-mark: 6666\nbase: &b { cipher: aes-128-gcm, password: secret }\nproxies:\n  - { name: 🇭🇰 香港S01, type: ss, server: 1.2.3.4, port: 8388, <<: *b }\nproxy-groups:\n  - { name: PROXY, type: select, proxies: [🇭🇰 香港S01, DIRECT] }\nrules:\n  - MATCH,PROXY\n"
            }),
        )
        .await;
        assert!(create_resp.ok, "create_profile failed: {:?}", create_resp.error);

        let _ = dispatch_command(
            &state,
            "save_profile_file",
            json!({
                "index": "Script",
                "fileData": "function main(config) { config.rules.unshift('DOMAIN-SUFFIX,synology.com,DIRECT'); return config; }"
            }),
        )
        .await;

        let (rendered, _logs) = state.render_current_config().await?;
        assert_eq!(rendered.get("mixed-port").and_then(serde_yaml_ng::Value::as_u64), Some(7897));
        assert_eq!(rendered.get("allow-lan").and_then(serde_yaml_ng::Value::as_bool), Some(true));
        assert!(!rendered.contains_key("routing-mark"));
        if let Some(dns) = rendered.get("dns").and_then(serde_yaml_ng::Value::as_mapping) {
            assert!(!dns.contains_key("listen"), "privileged :53 dns.listen must be stripped");
        }

        assert!(resolve_jailed_path(&data_dir, "../etc/passwd").is_none());
        assert!(resolve_jailed_path(&data_dir, "icons/test.png").is_some());

        let _ = tokio::fs::remove_dir_all(&tmp).await;
        Ok(())
    }
}
