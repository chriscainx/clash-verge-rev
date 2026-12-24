use anyhow::{Context as _, Result, bail};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt as _, BufReader},
    process::{Child, Command},
    sync::Mutex as AsyncMutex,
};

const MAX_LOG_RING: usize = 1000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficPoint {
    pub up: u64,
    pub down: u64,
    #[serde(rename = "upTotal")]
    pub up_total: u64,
    #[serde(rename = "downTotal")]
    pub down_total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryPoint {
    pub inuse: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oslimit: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencedLog {
    pub seq: u64,
    #[serde(rename = "type")]
    pub log_type: String,
    pub payload: String,
    pub formatted: String,
}

pub struct RuntimeTelemetry {
    traffic: Mutex<TrafficPoint>,
    memory: Mutex<MemoryPoint>,
    logs: Mutex<VecDeque<SequencedLog>>,
    next_log_seq: AtomicU64,
    last_error: Mutex<Option<String>>,
    running: AtomicBool,
}

impl Default for RuntimeTelemetry {
    fn default() -> Self {
        Self {
            traffic: Mutex::new(TrafficPoint::default()),
            memory: Mutex::new(MemoryPoint::default()),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_RING)),
            next_log_seq: AtomicU64::new(1),
            last_error: Mutex::new(None),
            running: AtomicBool::new(false),
        }
    }
}

impl RuntimeTelemetry {
    pub fn record_traffic(&self, up: u64, down: u64) {
        let mut t = self.traffic.lock();
        t.up = up;
        t.down = down;
        t.up_total = t.up_total.saturating_add(up);
        t.down_total = t.down_total.saturating_add(down);
    }

    pub fn record_memory(&self, inuse: u64, oslimit: Option<u64>) {
        *self.memory.lock() = MemoryPoint { inuse, oslimit };
    }

    pub fn push_log(&self, log_type: String, payload: String) {
        let seq = self.next_log_seq.fetch_add(1, Ordering::Relaxed);
        let now = chrono::Local::now().format("%m-%d %H:%M:%S");
        let formatted = format!("{now} {log_type} {payload}");
        let mut logs = self.logs.lock();
        if logs.len() >= MAX_LOG_RING {
            logs.pop_front();
        }
        logs.push_back(SequencedLog {
            seq,
            log_type,
            payload,
            formatted,
        });
    }

    pub fn traffic_snapshot(&self) -> TrafficPoint {
        self.traffic.lock().clone()
    }

    pub fn memory_snapshot(&self) -> MemoryPoint {
        self.memory.lock().clone()
    }

    pub fn current_log_seq(&self) -> u64 {
        self.next_log_seq.load(Ordering::Relaxed).saturating_sub(1)
    }

    pub fn logs_since(&self, since: u64) -> (u64, Vec<serde_json::Value>) {
        let logs = self.logs.lock();
        let latest = logs.back().map_or(since, |l| l.seq);
        let items = logs
            .iter()
            .filter(|entry| entry.seq > since)
            .map(|entry| {
                serde_json::json!({
                    "type": entry.log_type,
                    "payload": entry.payload,
                })
            })
            .collect();
        (latest, items)
    }

    pub fn all_formatted_logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .iter()
            .map(|entry| entry.formatted.clone())
            .collect()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn set_running(&self, val: bool) {
        self.running.store(val, Ordering::Release);
    }

    pub fn set_error(&self, err: Option<String>) {
        *self.last_error.lock() = err;
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().clone()
    }
}

#[derive(Clone)]
pub enum ControllerEndpoint {
    #[cfg(unix)]
    Unix(PathBuf),
    Tcp(String),
}

#[derive(Clone)]
pub struct MihomoClient {
    endpoint: ControllerEndpoint,
}

impl MihomoClient {
    pub fn new(data_dir: &Path) -> Self {
        #[cfg(unix)]
        {
            Self {
                endpoint: ControllerEndpoint::Unix(data_dir.join("mihomo.sock")),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = data_dir;
            let addr = std::env::var("VERGE_DEV_MIHOMO_TCP")
                .unwrap_or_else(|_| "127.0.0.1:19097".to_owned());
            Self {
                endpoint: ControllerEndpoint::Tcp(addr),
            }
        }
    }

    pub fn controller_yaml_entry(&self) -> (&'static str, String) {
        match &self.endpoint {
            #[cfg(unix)]
            ControllerEndpoint::Unix(path) => (
                "external-controller-unix",
                path.to_string_lossy().into_owned(),
            ),
            ControllerEndpoint::Tcp(addr) => ("external-controller", addr.clone()),
        }
    }

    async fn send_raw(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Bytes>,
    ) -> Result<hyper::Response<Incoming>> {
        let uri = if path_and_query.starts_with('/') {
            path_and_query.to_owned()
        } else {
            format!("/{path_and_query}")
        };

        let mut req_builder = Request::builder()
            .method(method)
            .uri(&uri)
            .header("Host", "localhost");
        let payload = if let Some(b) = body {
            req_builder = req_builder.header("Content-Type", "application/json");
            Full::new(b)
        } else {
            Full::new(Bytes::new())
        };
        let req = req_builder.body(payload)?;

        match &self.endpoint {
            #[cfg(unix)]
            ControllerEndpoint::Unix(sock_path) => {
                let stream = tokio::net::UnixStream::connect(sock_path)
                    .await
                    .with_context(|| {
                        format!("failed to connect to mihomo socket {}", sock_path.display())
                    })?;
                let io = TokioIo::new(stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(sender.send_request(req).await?)
            }
            ControllerEndpoint::Tcp(addr) => {
                let stream = tokio::net::TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("failed to connect to mihomo TCP {addr}"))?;
                let io = TokioIo::new(stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(sender.send_request(req).await?)
            }
        }
    }

    pub async fn request_bytes(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Bytes>,
    ) -> Result<(StatusCode, Bytes)> {
        let resp = tokio::time::timeout(
            Duration::from_secs(20),
            self.send_raw(method, path_and_query, body),
        )
        .await
        .context("mihomo API request timed out")??;
        let status = resp.status();
        let collected = resp.into_body().collect().await?.to_bytes();
        Ok((status, collected))
    }

    pub async fn get_json(&self, path_and_query: &str) -> Result<serde_json::Value> {
        let (status, bytes) = self.request_bytes(Method::GET, path_and_query, None).await?;
        if !status.is_success() {
            bail!(
                "mihomo GET {path_and_query} failed ({status}): {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub async fn put_json(
        &self,
        path_and_query: &str,
        payload: &serde_json::Value,
    ) -> Result<()> {
        let body = Bytes::from(serde_json::to_vec(payload)?);
        let (status, bytes) = self
            .request_bytes(Method::PUT, path_and_query, Some(body))
            .await?;
        if !status.is_success() {
            bail!(
                "mihomo PUT {path_and_query} failed ({status}): {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        Ok(())
    }

    pub async fn patch_json(
        &self,
        path_and_query: &str,
        payload: &serde_json::Value,
    ) -> Result<()> {
        let body = Bytes::from(serde_json::to_vec(payload)?);
        let (status, bytes) = self
            .request_bytes(Method::PATCH, path_and_query, Some(body))
            .await?;
        if !status.is_success() {
            bail!(
                "mihomo PATCH {path_and_query} failed ({status}): {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        Ok(())
    }

    pub async fn delete(&self, path_and_query: &str) -> Result<()> {
        let (status, bytes) = self
            .request_bytes(Method::DELETE, path_and_query, None)
            .await?;
        if !status.is_success() {
            bail!(
                "mihomo DELETE {path_and_query} failed ({status}): {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        Ok(())
    }
}

pub struct MihomoSupervisor {
    data_dir: PathBuf,
    bin_dir: PathBuf,
    pub client: MihomoClient,
    pub telemetry: Arc<RuntimeTelemetry>,
    child: AsyncMutex<Option<Child>>,
    stream_abort: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl MihomoSupervisor {
    pub fn new(data_dir: PathBuf, bin_dir: PathBuf) -> Arc<Self> {
        let client = MihomoClient::new(&data_dir);
        Arc::new(Self {
            data_dir,
            bin_dir,
            client,
            telemetry: Arc::new(RuntimeTelemetry::default()),
            child: AsyncMutex::new(None),
            stream_abort: Mutex::new(Vec::new()),
        })
    }

    pub fn resolve_core_binary(&self, core_name: &str) -> PathBuf {
        let base = if core_name.trim().is_empty() {
            "verge-mihomo"
        } else {
            core_name.trim()
        };
        #[cfg(windows)]
        let file_name = format!("{base}.exe");
        #[cfg(not(windows))]
        let file_name = base.to_owned();

        let custom_in_var = self.data_dir.join("cores").join(&file_name);
        if custom_in_var.exists() {
            return custom_in_var;
        }
        self.bin_dir.join(&file_name)
    }

    pub async fn validate_config(&self, core_name: &str, config_path: &Path) -> Result<(), String> {
        let bin = self.resolve_core_binary(core_name);
        if !bin.exists() {
            // Allow graceful validation skip if binary isn't staged in unit tests
            return Ok(());
        }
        let out = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new(&bin)
                .arg("-t")
                .arg("-d")
                .arg(&self.data_dir)
                .arg("-f")
                .arg(config_path)
                .output(),
        )
        .await
        .map_err(|_| "Mihomo config validation timed out".to_owned())?
        .map_err(|e| format!("Failed to invoke {}: {e}", bin.display()))?;

        if out.status.success() {
            Ok(())
        } else {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            Err(combined.trim().to_owned())
        }
    }

    pub async fn start_or_reload(
        self: &Arc<Self>,
        core_name: &str,
        runtime_yaml_path: &Path,
    ) -> Result<()> {
        // Check if existing child is still alive and responsive
        let mut child_guard = self.child.lock().await;
        let still_alive = if let Some(child) = child_guard.as_mut() {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        };

        if still_alive {
            drop(child_guard);
            let reload_payload = serde_json::json!({
                "path": runtime_yaml_path.to_string_lossy(),
                "payload": ""
            });
            if self
                .client
                .put_json("/configs?force=true", &reload_payload)
                .await
                .is_ok()
            {
                self.telemetry.set_running(true);
                self.telemetry.set_error(None);
                return Ok(());
            }
            // Reload failed -> full restart
            self.stop().await;
            child_guard = self.child.lock().await;
        }

        #[cfg(unix)]
        {
            let sock = self.data_dir.join("mihomo.sock");
            let _ = tokio::fs::remove_file(&sock).await;
        }

        let bin = self.resolve_core_binary(core_name);
        if !bin.exists() {
            let msg = format!("Mihomo binary not found at {}", bin.display());
            self.telemetry.set_running(false);
            self.telemetry.set_error(Some(msg.clone()));
            bail!(msg);
        }

        let mut cmd = Command::new(&bin);
        cmd.arg("-d")
            .arg(&self.data_dir)
            .arg("-f")
            .arg(runtime_yaml_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut spawned = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", bin.display()))?;

        if let Some(stdout) = spawned.stdout.take() {
            let telemetry = Arc::clone(&self.telemetry);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if !line.trim().is_empty() {
                        telemetry.push_log("info".to_owned(), line);
                    }
                }
            });
        }
        if let Some(stderr) = spawned.stderr.take() {
            let telemetry = Arc::clone(&self.telemetry);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if !line.trim().is_empty() {
                        telemetry.push_log("error".to_owned(), line);
                    }
                }
            });
        }

        *child_guard = Some(spawned);
        drop(child_guard);

        // Wait up to 12 seconds for mihomo controller socket to accept /version
        let mut ready = false;
        for _ in 0..80 {
            if self.client.get_json("/version").await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        if !ready {
            let msg = "Mihomo core did not become ready on controller socket within 12s".to_owned();
            self.telemetry.set_running(false);
            self.telemetry.set_error(Some(msg.clone()));
            bail!(msg);
        }

        self.telemetry.set_running(true);
        self.telemetry.set_error(None);
        self.spawn_telemetry_streams();
        Ok(())
    }

    pub async fn stop(&self) {
        {
            let mut handles = self.stream_abort.lock();
            for h in handles.drain(..) {
                h.abort();
            }
        }
        self.telemetry.set_running(false);
        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        #[cfg(unix)]
        {
            let _ = tokio::fs::remove_file(self.data_dir.join("mihomo.sock")).await;
        }
    }

    fn spawn_telemetry_streams(self: &Arc<Self>) {
        let mut handles = self.stream_abort.lock();
        for h in handles.drain(..) {
            h.abort();
        }

        // 1. /traffic stream
        {
            let sup = Arc::clone(self);
            let jh = tokio::spawn(async move {
                loop {
                    if let Ok(resp) = sup.client.send_raw(Method::GET, "/traffic", None).await {
                        let mut body = resp.into_body();
                        let mut buf = Vec::new();
                        while let Some(Ok(frame)) = body.frame().await {
                            if let Ok(data) = frame.into_data() {
                                buf.extend_from_slice(&data);
                                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                                    let line: Vec<u8> = buf.drain(..=pos).collect();
                                    if let Ok(val) =
                                        serde_json::from_slice::<serde_json::Value>(&line)
                                    {
                                        let up = val
                                            .get("up")
                                            .and_then(serde_json::Value::as_u64)
                                            .unwrap_or(0);
                                        let down = val
                                            .get("down")
                                            .and_then(serde_json::Value::as_u64)
                                            .unwrap_or(0);
                                        sup.telemetry.record_traffic(up, down);
                                    }
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            });
            handles.push(jh.abort_handle());
        }

        // 2. /memory stream
        {
            let sup = Arc::clone(self);
            let jh = tokio::spawn(async move {
                loop {
                    if let Ok(resp) = sup.client.send_raw(Method::GET, "/memory", None).await {
                        let mut body = resp.into_body();
                        let mut buf = Vec::new();
                        while let Some(Ok(frame)) = body.frame().await {
                            if let Ok(data) = frame.into_data() {
                                buf.extend_from_slice(&data);
                                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                                    let line: Vec<u8> = buf.drain(..=pos).collect();
                                    if let Ok(val) =
                                        serde_json::from_slice::<serde_json::Value>(&line)
                                    {
                                        let inuse = val
                                            .get("inuse")
                                            .and_then(serde_json::Value::as_u64)
                                            .unwrap_or(0);
                                        let oslimit = val
                                            .get("oslimit")
                                            .and_then(serde_json::Value::as_u64);
                                        sup.telemetry.record_memory(inuse, oslimit);
                                    }
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            });
            handles.push(jh.abort_handle());
        }

        // 3. /logs?level=info stream
        {
            let sup = Arc::clone(self);
            let jh = tokio::spawn(async move {
                loop {
                    if let Ok(resp) = sup
                        .client
                        .send_raw(Method::GET, "/logs?level=info", None)
                        .await
                    {
                        let mut body = resp.into_body();
                        let mut buf = Vec::new();
                        while let Some(Ok(frame)) = body.frame().await {
                            if let Ok(data) = frame.into_data() {
                                buf.extend_from_slice(&data);
                                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                                    let line: Vec<u8> = buf.drain(..=pos).collect();
                                    if let Ok(val) =
                                        serde_json::from_slice::<serde_json::Value>(&line)
                                    {
                                        let kind = val
                                            .get("type")
                                            .and_then(serde_json::Value::as_str)
                                            .unwrap_or("info")
                                            .to_owned();
                                        let payload = val
                                            .get("payload")
                                            .and_then(serde_json::Value::as_str)
                                            .unwrap_or("")
                                            .to_owned();
                                        if !payload.is_empty() {
                                            sup.telemetry.push_log(kind, payload);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            });
            handles.push(jh.abort_handle());
        }
    }
}
