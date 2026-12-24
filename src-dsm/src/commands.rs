use crate::state::{
    AppState, CHAIN_PREFIX, DispatchedEvent, ITEM_LOCAL_TEMPLATE, make_uid, read_dsm_system_proxy,
};
use anyhow::{Context as _, Result, bail};
use clash_verge_backup_archive::BackupWriter;
use clash_verge_dns_policy::{ProfileDnsSettings, dns_override_source};
use clash_verge_media_unlock::{
    check_media_unlock as run_media_unlock_all,
    check_media_unlock_item as run_media_unlock_one, default_unlock_items,
};
use clash_verge_profile::{
    PrfItem, PrfOption, PrfSelected, ProxyChain, RemoteProfileRefresh,
};
use clash_verge_profile_script::{MainDeclaration, validate as validate_js_script};
use clash_verge_subscription::decode_subscription_link;
use network_interface::NetworkInterfaceConfig as _;
use serde::Serialize;
use serde_json::{Value as JsonValue, json};
use serde_yaml_ng::Mapping;
use std::{
    fs::File,
    io::{Read as _, Write as _},
    net::{TcpListener, UdpSocket},
    path::Path,
    sync::Arc,
    time::Instant,
};
use tristr::alias::String as TriString;
use zip::ZipArchive;

#[derive(Debug, Serialize)]
pub struct ChannelMessage {
    pub id: u64,
    pub payload: JsonValue,
}

#[derive(Debug, Serialize)]
pub struct InvokeResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonValue>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<DispatchedEvent>,
    #[serde(rename = "channelMessages", skip_serializing_if = "Vec::is_empty")]
    pub channel_messages: Vec<ChannelMessage>,
}

fn parse_channel_id(val: Option<&JsonValue>) -> Option<u64> {
    let raw = val?.as_str()?;
    raw.strip_prefix("__CHANNEL__:")?.parse::<u64>().ok()
}

fn sanitize_filename(name: &str) -> String {
    Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect()
}

fn local_proxy_url(scheme: &str, host: &str, port: u16) -> String {
    let mut out = String::from(scheme);
    out.push_str("://");
    out.push_str(host);
    out.push(':');
    out.push_str(&port.to_string());
    out
}

fn read_dsm_version() -> (String, String) {
    if let Ok(raw) = std::fs::read_to_string("/etc.defaults/VERSION") {
        let mut prod = String::from("Synology DSM");
        let mut ver = String::new();
        let mut build = String::new();
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim().trim_matches('"');
                match k.trim() {
                    "productversion" => ver = v.to_owned(),
                    "buildnumber" => build = v.to_owned(),
                    "unique" if !v.is_empty() => prod = format!("Synology DSM ({v})"),
                    _ => {}
                }
            }
        }
        if !ver.is_empty() {
            let full = if build.is_empty() {
                ver
            } else {
                format!("{ver}-{build}")
            };
            return (prod, full);
        }
    }
    (
        std::env::consts::OS.to_owned(),
        std::env::consts::ARCH.to_owned(),
    )
}

pub async fn dispatch_command(
    state: &Arc<AppState>,
    cmd: &str,
    args: JsonValue,
) -> InvokeResponse {
    let before_seq = state.events.current_seq();
    let mut channel_messages = Vec::new();

    let result = execute_inner(state, cmd, &args, &mut channel_messages).await;
    let (_, events) = state.events.since(before_seq);

    match result {
        Ok(data) => InvokeResponse {
            ok: true,
            data: Some(data),
            error: None,
            events,
            channel_messages,
        },
        Err(err) => InvokeResponse {
            ok: false,
            data: None,
            error: Some(json!({ "detail": format!("{err:#}") })),
            events,
            channel_messages,
        },
    }
}

async fn execute_inner(
    state: &Arc<AppState>,
    cmd: &str,
    args: &JsonValue,
    channels: &mut Vec<ChannelMessage>,
) -> Result<JsonValue> {
    match cmd {
        // --- System & App metadata ---
        "get_system_info" => {
            let (system_name, system_version) = read_dsm_version();
            Ok(json!({
                "system_name": system_name,
                "system_version": system_version,
            }))
        }
        "get_app_uptime" => Ok(json!(state.started_at.elapsed().as_millis() as u64)),
        "export_diagnostic_info" => Ok(JsonValue::Null),
        "get_system_hostname" => {
            Ok(json!(gethostname::gethostname().to_string_lossy().into_owned()))
        }
        "get_app_dir" => Ok(json!(state.data_dir.to_string_lossy().into_owned())),
        "get_embedded_server_port" => Ok(json!(0)),
        "open_app_dir" | "open_logs_dir" | "open_core_dir" | "open_devtools"
        | "invoke_uwp_tool" | "entry_lightweight_mode" | "exit_app" => Ok(JsonValue::Null),

        "restart_app" | "restart_core" => {
            state.mihomo.stop().await;
            state.regenerate_and_apply(false).await?;
            Ok(JsonValue::Null)
        }

        "copy_clash_env" => {
            let port = state.current_mixed_port().await;
            let http_u = local_proxy_url("http", "127.0.0.1", port);
            let socks_u = local_proxy_url("socks5", "127.0.0.1", port);
            let env_type = state
                .verge
                .read()
                .await
                .get("env_type")
                .and_then(JsonValue::as_str)
                .unwrap_or("bash")
                .to_owned();
            let snippet = match env_type.as_str() {
                "cmd" => format!("set http_proxy={http_u}\r\nset https_proxy={http_u}"),
                "powershell" => {
                    format!("$env:HTTP_PROXY=\"{http_u}\"; $env:HTTPS_PROXY=\"{http_u}\"")
                }
                _ => format!(
                    "export https_proxy={http_u} http_proxy={http_u} all_proxy={socks_u}"
                ),
            };
            Ok(json!(snippet))
        }

        "get_network_interfaces" => {
            let list = network_interface::NetworkInterface::show()
                .unwrap_or_default()
                .into_iter()
                .map(|ni| ni.name)
                .collect::<Vec<_>>();
            Ok(json!(list))
        }
        "get_network_interfaces_info" => {
            let views = network_interface::NetworkInterface::show()
                .unwrap_or_default()
                .into_iter()
                .map(|ni| {
                    let addrs = ni
                        .addr
                        .into_iter()
                        .map(|a| match a {
                            network_interface::Addr::V4(v4) => {
                                json!({ "V4": { "ip": v4.ip.to_string() } })
                            }
                            network_interface::Addr::V6(v6) => {
                                json!({ "V6": { "ip": v6.ip.to_string() } })
                            }
                        })
                        .collect::<Vec<_>>();
                    json!({
                        "name": ni.name,
                        "addr": addrs,
                        "mac_addr": ni.mac_addr,
                    })
                })
                .collect::<Vec<_>>();
            Ok(json!(views))
        }
        "tailscale_route_conflicts" => Ok(json!([])),

        // --- Ports, Listener probe & Sysproxy ---
        "probe_listener" => {
            let req = args.get("request").unwrap_or(args);
            let address = req
                .get("address")
                .and_then(JsonValue::as_str)
                .unwrap_or("0.0.0.0:7897");
            let transports = req
                .get("transports")
                .and_then(JsonValue::as_array)
                .cloned()
                .unwrap_or_else(|| vec![json!("tcp")]);

            let current_port = state.current_mixed_port().await;
            let parsed_port = address
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok());
            let Some(port) = parsed_port else {
                return Ok(json!({ "status": "invalid", "message": "Invalid address" }));
            };
            if port == current_port {
                return Ok(json!({ "status": "available" }));
            }
            for tr in transports {
                let kind = tr.as_str().unwrap_or("tcp");
                if kind == "tcp" && TcpListener::bind(("127.0.0.1", port)).is_err() {
                    return Ok(json!({ "status": "conflict", "port": port, "transport": "tcp" }));
                }
                if kind == "udp" && UdpSocket::bind(("127.0.0.1", port)).is_err() {
                    return Ok(json!({ "status": "conflict", "port": port, "transport": "udp" }));
                }
            }
            Ok(json!({ "status": "available" }))
        }

        "save_proxy_ports" => {
            let settings = args
                .get("settings")
                .context("missing settings in save_proxy_ports")?;
            let mixed_port = settings
                .get("mixedPort")
                .and_then(JsonValue::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(7897);
            let socks_enabled = settings
                .pointer("/socks/enabled")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let socks_port = settings
                .pointer("/socks/port")
                .and_then(JsonValue::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(7898);
            let http_enabled = settings
                .pointer("/http/enabled")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let http_port = settings
                .pointer("/http/port")
                .and_then(JsonValue::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(7899);

            {
                let mut v = state.verge.write().await;
                v.insert("verge_mixed_port".to_owned(), json!(mixed_port));
                v.insert("verge_socks_enabled".to_owned(), json!(socks_enabled));
                v.insert("verge_socks_port".to_owned(), json!(socks_port));
                v.insert("verge_http_enabled".to_owned(), json!(http_enabled));
                v.insert("verge_port".to_owned(), json!(http_port));
            }
            state.save_verge().await?;

            {
                let mut c = state.clash.write().await;
                c.insert("mixed-port".into(), mixed_port.into());
                c.insert("socks-port".into(), socks_port.into());
                c.insert("port".into(), http_port.into());
            }
            state.save_clash().await?;
            let _ = state.regenerate_and_apply(false).await;
            state
                .events
                .emit("verge://refresh-verge-config", JsonValue::Null);
            Ok(json!({ "status": "saved" }))
        }

        "get_sys_proxy" => {
            if let Some(dsm_proxy) = read_dsm_system_proxy() {
                Ok(json!({
                    "enable": true,
                    "server": dsm_proxy,
                    "bypass": "localhost,127.0.0.1,192.168.0.0/16,10.0.0.0/8",
                }))
            } else {
                let port = state.current_mixed_port().await;
                Ok(json!({
                    "enable": false,
                    "server": format!("127.0.0.1:{port}"),
                    "bypass": "",
                }))
            }
        }
        "get_auto_proxy" => Ok(json!({ "enable": false, "url": "" })),

        // --- RunState, Core & Service stubs ---
        "get_runtime_state" => Ok(state.run_state_json()),
        "get_pending_failures" => Ok(json!([])),
        "get_sidecar_failure" => Ok(json!({
            "revision": 1,
            "detail": state.mihomo.telemetry.last_error(),
        })),
        "get_core_startup_error" => {
            if let Some(detail) = state.mihomo.telemetry.last_error() {
                Ok(json!({ "kind": "startFailed", "detail": detail }))
            } else {
                Ok(JsonValue::Null)
            }
        }
        "install_service" | "reinstall_service" | "repair_service" => Ok(json!({
            "status": "sidecar",
            "reason": "DSM 7.2+ package runs in unprivileged Sidecar mode without root service",
        })),
        "uninstall_service" | "continue_with_sidecar" | "sync_runtime_providers" => {
            Ok(JsonValue::Null)
        }
        "is_clash_core_installed" => {
            let core = args
                .get("clashCore")
                .and_then(JsonValue::as_str)
                .unwrap_or("verge-mihomo");
            Ok(json!(state.mihomo.resolve_core_binary(core).exists()))
        }
        "change_clash_core" => {
            let core = args
                .get("clashCore")
                .and_then(JsonValue::as_str)
                .unwrap_or("verge-mihomo")
                .to_owned();
            if !state.mihomo.resolve_core_binary(&core).exists() {
                return Ok(json!({
                    "code": "CORE_BINARY_MISSING",
                    "detail": format!("Core binary '{core}' is not installed in this SPK"),
                }));
            }
            state
                .verge
                .write()
                .await
                .insert("clash_core".to_owned(), json!(core));
            state.save_verge().await?;
            state.mihomo.stop().await;
            state.regenerate_and_apply(false).await?;
            Ok(JsonValue::Null)
        }
        "upgrade_clash_core" => Ok(json!({ "upgraded": false })),
        "download_clash_core" => Ok(json!(false)),
        "cancel_clash_core_download" | "cancel_update_download" => Ok(JsonValue::Null),
        "install_update" => Ok(json!("cancelled")),
        "take_core_fallback_notice" | "take_service_repair_notice" => Ok(json!(false)),
        "take_dns_override_notice" => {
            let val = std::mem::replace(&mut *state.dns_override_notice.lock(), false);
            Ok(json!(val))
        }
        "take_service_fallback_notice" | "take_service_owner_notice" => Ok(JsonValue::Null),
        "take_discarded_keys_notice" => Ok(json!(state.discarded_keys_notice.lock().take())),

        // --- Verge Config ---
        "get_verge_config" => {
            let v = state.verge.read().await;
            Ok(JsonValue::Object(v.clone()))
        }
        "patch_verge_config" => {
            let payload = args
                .get("payload")
                .and_then(JsonValue::as_object)
                .context("missing payload object in patch_verge_config")?;

            let mut need_regen = false;
            {
                let mut v = state.verge.write().await;
                for (k, val) in payload {
                    if matches!(
                        k.as_str(),
                        "enable_tun_mode" | "enable_system_proxy" | "enable_auto_launch"
                    ) {
                        v.insert(k.clone(), json!(false));
                        continue;
                    }
                    if matches!(
                        k.as_str(),
                        "verge_mixed_port"
                            | "verge_socks_port"
                            | "verge_socks_enabled"
                            | "verge_port"
                            | "verge_http_enabled"
                            | "enable_builtin_enhanced"
                            | "enable_dns_settings"
                    ) {
                        need_regen = true;
                    }
                    v.insert(k.clone(), val.clone());
                }
            }
            state.save_verge().await?;
            if need_regen {
                let _ = state.regenerate_and_apply(false).await;
            }
            state
                .events
                .emit("verge://refresh-verge-config", JsonValue::Null);
            Ok(JsonValue::Null)
        }

        // --- Clash Config, Runtime & Proxy View ---
        "get_clash_info" => {
            let c = state.clash.read().await;
            let num = |k: &str, def: u16| {
                c.get(k)
                    .and_then(serde_yaml_ng::Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                    .unwrap_or(def)
            };
            let (_, ctrl_val) = state.mihomo.client.controller_yaml_entry();
            Ok(json!({
                "mixed_port": num("mixed-port", state.current_mixed_port().await),
                "socks_port": num("socks-port", 7898),
                "port": num("port", 7899),
                "server": ctrl_val,
                "secret": c.get("secret").and_then(serde_yaml_ng::Value::as_str),
            }))
        }
        "get_clash_mode" => {
            let mode = state
                .clash
                .read()
                .await
                .get("mode")
                .and_then(serde_yaml_ng::Value::as_str)
                .unwrap_or("rule")
                .to_owned();
            Ok(json!(mode))
        }
        "patch_clash_mode" => {
            let mode = args
                .get("payload")
                .and_then(JsonValue::as_str)
                .unwrap_or("rule")
                .to_owned();
            state
                .clash
                .write()
                .await
                .insert("mode".into(), mode.clone().into());
            state.save_clash().await?;
            if state.mihomo.telemetry.is_running() {
                let _ = state
                    .mihomo
                    .client
                    .patch_json("/configs", &json!({ "mode": mode }))
                    .await;
            }
            let _ = state.regenerate_and_apply(false).await;
            Ok(JsonValue::Null)
        }
        "patch_clash_config" => {
            let payload = args
                .get("payload")
                .context("missing payload in patch_clash_config")?;
            let patch_map: Mapping = serde_yaml_ng::from_str(&serde_yaml_ng::to_string(payload)?)?;
            {
                let mut c = state.clash.write().await;
                for (k, v) in patch_map {
                    if k.as_str() == Some("mixed-port")
                        && let Some(p) = v.as_u64().and_then(|n| u16::try_from(n).ok())
                    {
                        state
                            .verge
                            .write()
                            .await
                            .insert("verge_mixed_port".to_owned(), json!(p));
                    }
                    c.insert(k, v);
                }
            }
            state.save_verge().await?;
            state.save_clash().await?;
            if state.mihomo.telemetry.is_running() {
                let _ = state.mihomo.client.patch_json("/configs", payload).await;
            }
            let _ = state.regenerate_and_apply(false).await;
            Ok(JsonValue::Null)
        }
        "get_runtime_config" => {
            let rt = state.runtime.read().await;
            match &rt.config {
                Some(cfg) => Ok(serde_json::to_value(cfg)?),
                None => Ok(JsonValue::Null),
            }
        }
        "get_runtime_yaml" => Ok(json!(state.runtime.read().await.yaml)),
        "get_runtime_logs" => Ok(serde_json::to_value(&state.runtime.read().await.logs)?),
        "get_clash_logs" => Ok(json!(state.mihomo.telemetry.all_formatted_logs())),
        "get_proxy_view" => Ok(serde_json::to_value(state.build_proxy_view().await?)?),

        "switch_proxy_node" => {
            let group_name = args
                .get("groupName")
                .and_then(JsonValue::as_str)
                .context("missing groupName")?;
            let proxy_name = args
                .get("proxyName")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let unfix = args
                .get("unfix")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);

            let encoded = percent_encoding::utf8_percent_encode(
                group_name,
                percent_encoding::NON_ALPHANUMERIC,
            )
            .to_string();

            if unfix {
                state
                    .mihomo
                    .client
                    .delete(&format!("/proxies/{encoded}"))
                    .await?;
            } else {
                state
                    .mihomo
                    .client
                    .put_json(
                        &format!("/proxies/{encoded}"),
                        &json!({ "name": proxy_name }),
                    )
                    .await?;
            }

            // Persist node choice in active profile's `selected` list
            {
                let mut profiles = state.profiles.write().await;
                if let Some(curr_uid) = profiles.current.clone()
                    && let Ok(item) = profiles.get_item_mut(&curr_uid)
                {
                    let list = item.selected.get_or_insert_with(Vec::new);
                    if unfix {
                        list.retain(|s| s.name.as_deref() != Some(group_name));
                    } else if let Some(existing) =
                        list.iter_mut().find(|s| s.name.as_deref() == Some(group_name))
                    {
                        existing.now = Some(proxy_name.into());
                    } else {
                        list.push(PrfSelected {
                            name: Some(group_name.into()),
                            now: Some(proxy_name.into()),
                        });
                    }
                }
            }
            state.save_profiles().await?;
            state
                .events
                .emit("verge://refresh-proxy-config", JsonValue::Null);
            Ok(JsonValue::Null)
        }

        "set_proxy_chain" => {
            let profile_uid = args
                .get("profileUid")
                .and_then(JsonValue::as_str)
                .context("missing profileUid")?;
            let group_names: Vec<String> = args
                .get("groupNames")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let action = args.get("action").context("missing action")?;

            let mut updated_names = Vec::new();
            {
                let mut profiles = state.profiles.write().await;
                let item = profiles.get_item_mut(profile_uid)?;
                if let Some(action_str) = action.as_str() {
                    match action_str {
                        "disconnect" => {
                            for g in &group_names {
                                if let Some(chain) = item.proxy_chains.get(g.as_str())
                                    && let Some(prev) = chain.previous.clone()
                                    && let Some(sel) = item.selected.as_mut()
                                    && let Some(entry) =
                                        sel.iter_mut().find(|s| s.name.as_deref() == Some(g))
                                {
                                    entry.now = Some(prev);
                                }
                            }
                        }
                        "delete" => {
                            for g in &group_names {
                                item.proxy_chains.remove(g.as_str());
                            }
                        }
                        "clearUnused" => {
                            let selected_names: Vec<String> = item
                                .selected_chains()
                                .map(|(g, _)| g.to_string())
                                .collect();
                            item.proxy_chains
                                .retain(|k, _| selected_names.iter().any(|s| s == k.as_str()));
                        }
                        _ => {}
                    }
                } else if let Some(nodes_arr) = action.get("connect").and_then(JsonValue::as_array)
                {
                    let nodes: Vec<TriString> = nodes_arr
                        .iter()
                        .filter_map(JsonValue::as_str)
                        .map(TriString::from)
                        .collect();
                    if nodes.len() >= 2 {
                        for g in &group_names {
                            let chain_name: TriString = format!("{CHAIN_PREFIX}{g}").into();
                            let prev = item
                                .selected
                                .as_ref()
                                .and_then(|s| {
                                    s.iter()
                                        .find(|e| e.name.as_deref() == Some(g))
                                        .and_then(|e| e.now.clone())
                                })
                                .filter(|n| !n.starts_with(CHAIN_PREFIX));
                            item.proxy_chains.insert(
                                g.as_str().into(),
                                ProxyChain {
                                    name: chain_name.clone(),
                                    nodes: nodes.clone(),
                                    previous: prev,
                                },
                            );
                            let sel = item.selected.get_or_insert_with(Vec::new);
                            if let Some(entry) =
                                sel.iter_mut().find(|e| e.name.as_deref() == Some(g))
                            {
                                entry.now = Some(chain_name.clone());
                            } else {
                                sel.push(PrfSelected {
                                    name: Some(g.as_str().into()),
                                    now: Some(chain_name.clone()),
                                });
                            }
                            updated_names.push(chain_name.to_string());
                        }
                    }
                }
            }
            state.save_profiles().await?;
            let _ = state.regenerate_and_apply(false).await;
            state
                .events
                .emit("verge://refresh-profiles", JsonValue::Null);
            Ok(json!(updated_names))
        }

        // --- DNS Configuration ---
        "save_dns_config" => {
            let dns_cfg = args
                .get("dnsConfig")
                .context("missing dnsConfig in save_dns_config")?;
            let yaml = serde_yaml_ng::to_string(dns_cfg)?;
            tokio::fs::write(state.dns_config_path(), yaml).await?;
            Ok(JsonValue::Null)
        }
        "apply_dns_config" => {
            let apply = args.get("apply").and_then(JsonValue::as_bool).unwrap_or(false);
            state
                .verge
                .write()
                .await
                .insert("enable_dns_settings".to_owned(), json!(apply));
            state.save_verge().await?;
            let _ = state.regenerate_and_apply(false).await;
            state
                .events
                .emit("verge://refresh-verge-config", JsonValue::Null);
            Ok(JsonValue::Null)
        }
        "set_dns_override" => {
            let profile_uid = args
                .get("profileUid")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let enabled = args
                .get("enabled")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let confirmation = args
                .get("confirmation")
                .and_then(JsonValue::as_str)
                .map(TriString::from);

            let profile_map = {
                let profiles = state.profiles.read().await;
                if let Ok(item) = profiles.get_item(profile_uid) {
                    let p = state
                        .profiles_dir()
                        .join(item.file.as_deref().unwrap_or_default());
                    let raw = tokio::fs::read_to_string(&p).await.unwrap_or_default();
                    serde_yaml_ng::from_str::<Mapping>(&raw).unwrap_or_default()
                } else {
                    Mapping::new()
                }
            };
            let source = dns_override_source(profile_uid, &profile_map).unwrap_or(None);
            match ProfileDnsSettings::request(enabled, source, confirmation) {
                Ok(settings) => {
                    {
                        let mut v = state.verge.write().await;
                        let table = v
                            .entry("profile_dns_settings")
                            .or_insert_with(|| json!({}))
                            .as_object_mut();
                        if let Some(map) = table {
                            map.insert(profile_uid.to_owned(), serde_json::to_value(settings)?);
                        }
                    }
                    state.save_verge().await?;
                    let _ = state.regenerate_and_apply(false).await;
                    state
                        .events
                        .emit("verge://refresh-verge-config", JsonValue::Null);
                    Ok(json!({ "status": "applied" }))
                }
                Err(req) => Ok(json!({
                    "status": "confirmation_required",
                    "source": req.source,
                })),
            }
        }
        "get_dns_config_content" => {
            if state.dns_config_path().exists() {
                Ok(json!(tokio::fs::read_to_string(state.dns_config_path()).await?))
            } else {
                Ok(JsonValue::Null)
            }
        }
        "validate_dns_config" => {
            if !state.dns_config_path().exists() {
                return Ok(json!({ "status": "valid" }));
            }
            let raw = tokio::fs::read_to_string(state.dns_config_path()).await?;
            match serde_yaml_ng::from_str::<Mapping>(&raw) {
                Ok(_) => Ok(json!({ "status": "valid" })),
                Err(err) => Ok(json!({
                    "status": "invalid",
                    "kind": "yamlSyntax",
                    "message": err.to_string(),
                })),
            }
        }

        // --- Profiles, Subscriptions, Merge & Script ---
        "get_profiles" => {
            let p = state.profiles.read().await;
            Ok(serde_json::to_value(&*p)?)
        }
        "enhance_profiles" => state.regenerate_and_apply(true).await,

        "patch_profiles_config" => {
            let next_curr = args
                .pointer("/profiles/current")
                .and_then(JsonValue::as_str)
                .map(TriString::from);
            let prev_curr = state.profiles.read().await.current.clone();
            state.profiles.write().await.current = next_curr.clone();
            let outcome = state.regenerate_and_apply(true).await?;
            if outcome.get("status").and_then(JsonValue::as_str) != Some("valid") {
                state.profiles.write().await.current = prev_curr;
                return Ok(outcome);
            }
            state.save_profiles().await?;
            if let Some(uid) = next_curr {
                state.events.emit("profile-changed", json!(uid));
            }
            state
                .events
                .emit("verge://refresh-profiles", JsonValue::Null);
            Ok(outcome)
        }

        "create_profile" => {
            let item_val = args.get("item").context("missing item")?;
            let file_data = args
                .get("fileData")
                .and_then(JsonValue::as_str)
                .map(TriString::from);
            let source: PrfItem = serde_json::from_value(item_val.clone())?;
            let itype = source.itype.as_deref().unwrap_or("local");
            let now = chrono::Local::now().timestamp() as usize;

            let created = match itype {
                "remote" => {
                    let raw_url = source
                        .url
                        .as_deref()
                        .context("remote profile requires url")?;
                    let (url, suggested_name, extra, interval, home, body) = state
                        .fetch_remote_subscription(raw_url, source.option.as_ref())
                        .await?;
                    let uid = make_uid("R");
                    let opt = state
                        .append_companions(PrfOption::for_remote(source.option.as_ref(), interval))
                        .await?;
                    let mut prf = PrfItem::remote(
                        uid,
                        url.as_str().into(),
                        source.name.as_ref(),
                        suggested_name,
                        source.desc.as_ref(),
                        RemoteProfileRefresh {
                            extra,
                            home,
                            updated: now,
                            option: opt,
                            body: body.clone(),
                        },
                    );
                    if let Some(f) = prf.file.as_deref() {
                        tokio::fs::write(state.profiles_dir().join(f), body.as_str()).await?;
                    }
                    prf.file_data = None;
                    prf
                }
                _ => {
                    let uid = make_uid("L");
                    let opt = state
                        .append_companions(PrfOption::for_local(source.option.as_ref()))
                        .await?;
                    let body = file_data.unwrap_or_else(|| ITEM_LOCAL_TEMPLATE.into());
                    let mut prf = PrfItem::local(uid, &source, opt, now, body.clone());
                    if let Some(f) = prf.file.as_deref() {
                        tokio::fs::write(state.profiles_dir().join(f), body.as_str()).await?;
                    }
                    prf.file_data = None;
                    prf
                }
            };

            let became_current = {
                let mut profiles = state.profiles.write().await;
                let was_none = profiles.current.is_none();
                profiles.append_item(&created);
                was_none && profiles.current.is_some()
            };
            state.save_profiles().await?;
            if became_current {
                let _ = state.regenerate_and_apply(false).await;
            }
            state
                .events
                .emit("verge://refresh-profiles", JsonValue::Null);
            Ok(JsonValue::Null)
        }

        "import_profile" => {
            let raw_input = args
                .get("url")
                .and_then(JsonValue::as_str)
                .context("missing url in import_profile")?
                .trim();
            let opt_in: Option<PrfOption> = args
                .get("option")
                .filter(|v| !v.is_null())
                .and_then(|v| serde_json::from_value(v.clone()).ok());

            let (resolved_url, link_name) = if raw_input.starts_with("clash://")
                || raw_input.starts_with("clash-verge://")
            {
                let parsed_deep = url::Url::parse(raw_input)
                    .context("Invalid subscription deep link URL")?;
                let link = decode_subscription_link(&parsed_deep)
                    .context("Invalid subscription deep link payload")?;
                (
                    link.url.into_owned(),
                    link.name.map(|n| TriString::from(n.as_ref())),
                )
            } else {
                (raw_input.to_owned(), None)
            };

            let (url, suggested_name, extra, interval, home, body) = state
                .fetch_remote_subscription(&resolved_url, opt_in.as_ref())
                .await?;
            let now = chrono::Local::now().timestamp() as usize;
            let uid = make_uid("R");
            let opt = state
                .append_companions(PrfOption::for_remote(opt_in.as_ref(), interval))
                .await?;
            let mut prf = PrfItem::remote(
                uid,
                url.as_str().into(),
                link_name.as_ref(),
                suggested_name,
                None,
                RemoteProfileRefresh {
                    extra,
                    home,
                    updated: now,
                    option: opt,
                    body: body.clone(),
                },
            );
            if let Some(f) = prf.file.as_deref() {
                tokio::fs::write(state.profiles_dir().join(f), body.as_str()).await?;
            }
            prf.file_data = None;

            let should_activate = {
                let mut profiles = state.profiles.write().await;
                let only_default_local = profiles
                    .items
                    .as_ref()
                    .is_some_and(|list| {
                        list.iter()
                            .filter(|i| matches!(i.itype.as_deref(), Some("local" | "remote")))
                            .count()
                            == 1
                            && list.iter().any(|i| {
                                i.itype.as_deref() == Some("local")
                                    && i.name.as_deref() == Some("Default Local")
                            })
                    });
                profiles.append_item(&prf);
                if only_default_local {
                    profiles.current = prf.uid.clone();
                    true
                } else {
                    false
                }
            };
            state.save_profiles().await?;
            if should_activate {
                let _ = state.regenerate_and_apply(false).await;
            }
            state
                .events
                .emit("verge://refresh-profiles", JsonValue::Null);
            Ok(JsonValue::Null)
        }

        "update_profile" => {
            let uid = args
                .get("index")
                .and_then(JsonValue::as_str)
                .context("missing index")?;
            let opt: Option<PrfOption> = args
                .get("option")
                .filter(|v| !v.is_null())
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            update_profile_by_uid(state, uid, opt).await?;
            Ok(JsonValue::Null)
        }

        "patch_profile" => {
            let uid = args
                .get("index")
                .and_then(JsonValue::as_str)
                .context("missing index")?;
            let patch: PrfItem = serde_json::from_value(
                args.get("profile").cloned().unwrap_or(JsonValue::Null),
            )?;
            let is_curr = {
                let mut profiles = state.profiles.write().await;
                let is_curr = profiles.current.as_deref() == Some(uid);
                let item = profiles.get_item_mut(uid)?;
                if patch.name.is_some() {
                    item.name = patch.name;
                }
                if patch.desc.is_some() {
                    item.desc = patch.desc;
                }
                if patch.url.is_some() {
                    item.url = patch.url;
                }
                if patch.selected.is_some() {
                    item.selected = patch.selected;
                }
                if patch.extra.is_some() {
                    item.extra = patch.extra;
                }
                if patch.updated.is_some() {
                    item.updated = patch.updated;
                }
                if patch.option.is_some() {
                    item.option = PrfOption::merge(item.option.as_ref(), patch.option.as_ref());
                }
                is_curr
            };
            state.save_profiles().await?;
            if is_curr {
                let _ = state.regenerate_and_apply(false).await;
            }
            state
                .events
                .emit("verge://refresh-profiles", JsonValue::Null);
            Ok(JsonValue::Null)
        }

        "reorder_profile" => {
            let active = args
                .get("activeId")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let over = args.get("overId").and_then(JsonValue::as_str).unwrap_or("");
            state.profiles.write().await.reorder(active, over);
            state.save_profiles().await?;
            state
                .events
                .emit("verge://refresh-profiles", JsonValue::Null);
            Ok(JsonValue::Null)
        }

        "delete_profile" => {
            let uid = args
                .get("index")
                .and_then(JsonValue::as_str)
                .context("missing index")?;
            let plan = state.profiles.write().await.plan_delete_item(uid)?;
            state.save_profiles().await?;
            for f in plan.files {
                let _ = tokio::fs::remove_file(state.profiles_dir().join(f.as_str())).await;
            }
            if plan.deleting_current {
                let _ = state.regenerate_and_apply(false).await;
            }
            state
                .events
                .emit("verge://refresh-profiles", JsonValue::Null);
            Ok(JsonValue::Null)
        }

        "read_profile_file" => {
            let uid = args
                .get("index")
                .and_then(JsonValue::as_str)
                .context("missing index")?;
            let file_name = {
                let profiles = state.profiles.read().await;
                let item = profiles.get_item(uid)?;
                item.file
                    .clone()
                    .context("profile item has no backing file")?
            };
            let content = tokio::fs::read_to_string(state.profiles_dir().join(file_name.as_str()))
                .await
                .unwrap_or_default();
            Ok(json!(content))
        }

        "save_profile_file" => {
            let uid = args
                .get("index")
                .and_then(JsonValue::as_str)
                .context("missing index")?;
            let Some(file_data) = args.get("fileData").and_then(JsonValue::as_str) else {
                return Ok(json!({ "status": "valid" }));
            };

            let (itype, file_name) = {
                let profiles = state.profiles.read().await;
                let item = profiles.get_item(uid)?;
                (
                    item.itype.clone().unwrap_or_default(),
                    item.file
                        .clone()
                        .context("profile item has no backing file")?,
                )
            };

            // Syntax validation matching desktop editor rules
            match itype.as_str() {
                "script" => match validate_js_script(file_data) {
                    Ok(MainDeclaration::Present) => {}
                    Ok(MainDeclaration::Missing) => {
                        return Ok(json!({
                            "status": "invalid",
                            "kind": "scriptMissingMain",
                            "message": "Script must define `function main(config, profileName)`",
                        }));
                    }
                    Err(msg) => {
                        return Ok(json!({
                            "status": "invalid",
                            "kind": "scriptSyntax",
                            "message": msg,
                        }));
                    }
                },
                "merge" | "local" | "remote" => {
                    if let Err(err) = serde_yaml_ng::from_str::<Mapping>(file_data) {
                        return Ok(json!({
                            "status": "invalid",
                            "kind": "yamlSyntax",
                            "message": err.to_string(),
                        }));
                    }
                }
                "rules" | "proxies" | "groups" => {
                    if let Err(err) =
                        serde_yaml_ng::from_str::<clash_verge_config_render::SeqMap>(file_data)
                    {
                        return Ok(json!({
                            "status": "invalid",
                            "kind": "yamlSyntax",
                            "message": err.to_string(),
                        }));
                    }
                }
                _ => {}
            }

            let file_path = state.profiles_dir().join(file_name.as_str());
            let old_content = tokio::fs::read_to_string(&file_path).await.ok();
            tokio::fs::write(&file_path, file_data).await?;

            let outcome = state.regenerate_and_apply(true).await?;
            if outcome.get("status").and_then(JsonValue::as_str) != Some("valid") {
                if let Some(prev) = old_content {
                    let _ = tokio::fs::write(&file_path, prev).await;
                }
                return Ok(outcome);
            }

            {
                let mut profiles = state.profiles.write().await;
                if let Ok(item) = profiles.get_item_mut(uid) {
                    item.updated = Some(chrono::Local::now().timestamp() as usize);
                }
            }
            state.save_profiles().await?;
            state
                .events
                .emit("verge://refresh-profiles", JsonValue::Null);
            Ok(outcome)
        }

        "view_profile" => Ok(JsonValue::Null),

        "get_next_update_time" => {
            let uid = args.get("uid").and_then(JsonValue::as_str).unwrap_or("");
            let profiles = state.profiles.read().await;
            if let Ok(item) = profiles.get_item(uid)
                && let Some(opt) = item.option.as_ref()
                && opt.allow_auto_update != Some(false)
                && let Some(interval) = opt.update_interval.filter(|&m| m > 0)
            {
                let updated = item.updated.unwrap_or(0) as u64;
                return Ok(json!(updated + interval * 60));
            }
            Ok(JsonValue::Null)
        }

        // --- Delay, Icons & Media Unlock ---
        "test_delay" => {
            let target_url = args
                .get("url")
                .and_then(JsonValue::as_str)
                .context("missing url")?;
            let mut opt = PrfOption::default();
            opt.self_proxy = Some(true);
            opt.timeout_seconds = Some(10);
            let client = state.build_http_client(Some(&opt)).await?;
            let t0 = Instant::now();
            let resp = client.head(target_url).send().await;
            let resp = match resp {
                Ok(r) => r,
                Err(_) => client.get(target_url).send().await?,
            };
            let _ = resp.status();
            Ok(json!(t0.elapsed().as_millis() as u64))
        }

        "download_icon_cache" => {
            let icon_url = args.get("url").and_then(JsonValue::as_str).unwrap_or("");
            let name = sanitize_filename(args.get("name").and_then(JsonValue::as_str).unwrap_or("icon.png"));
            let dest = state.icons_dir().join(&name);
            if !dest.exists() {
                let mut opt = PrfOption::default();
                opt.with_proxy = Some(true);
                opt.timeout_seconds = Some(15);
                let client = state.build_http_client(Some(&opt)).await?;
                let bytes = client.get(icon_url).send().await?.bytes().await?;
                tokio::fs::write(&dest, &bytes).await?;
            }
            Ok(json!(format!("icons/{name}")))
        }

        "copy_icon_file" => {
            let src_path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
            let info = args.get("iconInfo").context("missing iconInfo")?;
            let name = sanitize_filename(info.get("name").and_then(JsonValue::as_str).unwrap_or("common"));
            let current_t = sanitize_filename(info.get("current_t").and_then(JsonValue::as_str).unwrap_or("0"));
            let ext = Path::new(src_path)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("png");
            let target_name = format!("{name}-{current_t}.{ext}");
            let dest = state.icons_dir().join(&target_name);
            if Path::new(src_path).exists() {
                tokio::fs::copy(src_path, &dest).await?;
            }
            Ok(json!(format!("icons/{target_name}")))
        }

        "get_unlock_items" => Ok(serde_json::to_value(default_unlock_items())?),

        "check_media_unlock" => {
            let ch_id = parse_channel_id(args.get("onComplete"));
            let mut opt = PrfOption::default();
            opt.self_proxy = Some(true);
            opt.timeout_seconds = Some(15);
            let client = state.build_http_client(Some(&opt)).await?;
            let streamed = parking_lot::Mutex::new(Vec::new());
            let items = run_media_unlock_all(&client, |item| {
                if let Some(id) = ch_id
                    && let Ok(payload) = serde_json::to_value(item)
                {
                    streamed.lock().push(ChannelMessage { id, payload });
                }
            })
            .await;
            channels.extend(streamed.into_inner());
            Ok(serde_json::to_value(items)?)
        }

        "check_media_unlock_item" => {
            let name = args
                .get("name")
                .and_then(JsonValue::as_str)
                .context("missing name")?;
            let mut opt = PrfOption::default();
            opt.self_proxy = Some(true);
            opt.timeout_seconds = Some(15);
            let client = state.build_http_client(Some(&opt)).await?;
            let item = run_media_unlock_one(&client, name)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            Ok(serde_json::to_value(item)?)
        }

        // --- Local Backup & WebDAV Sync ---
        "create_local_backup" => {
            let filename = format!(
                "dsm-backup-{}.zip",
                chrono::Local::now().format("%Y-%m-%d_%H-%M-%S")
            );
            let zip_path = state.backups_dir().join(&filename);
            write_backup_zip(state, &zip_path)?;
            Ok(JsonValue::Null)
        }
        "list_local_backup" => {
            let mut entries = Vec::new();
            let mut rd = tokio::fs::read_dir(state.backups_dir()).await?;
            while let Ok(Some(entry)) = rd.next_entry().await {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("zip") {
                    continue;
                }
                if let Ok(meta) = entry.metadata().await {
                    let mtime: chrono::DateTime<chrono::Utc> = meta
                        .modified()
                        .unwrap_or_else(|_| std::time::SystemTime::now())
                        .into();
                    entries.push(json!({
                        "filename": entry.file_name().to_string_lossy(),
                        "path": path.to_string_lossy(),
                        "last_modified": mtime.to_rfc3339(),
                        "content_length": meta.len(),
                    }));
                }
            }
            Ok(json!(entries))
        }
        "delete_local_backup" => {
            let filename = sanitize_filename(
                args.get("filename")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(""),
            );
            let target = state.backups_dir().join(filename);
            if target.exists() {
                tokio::fs::remove_file(target).await?;
            }
            Ok(JsonValue::Null)
        }
        "restore_local_backup" => {
            let filename = sanitize_filename(
                args.get("filename")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(""),
            );
            let target = state.backups_dir().join(&filename);
            restore_backup_zip(state, &target).await?;
            Ok(JsonValue::Null)
        }
        "import_local_backup" => {
            let source = args
                .get("source")
                .and_then(JsonValue::as_str)
                .context("missing source")?;
            let src_path = Path::new(source);
            if !src_path.exists() {
                bail!("Uploaded backup file not found");
            }
            let filename = sanitize_filename(
                src_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("imported-backup.zip"),
            );
            let dest = state.backups_dir().join(&filename);
            tokio::fs::copy(src_path, &dest).await?;
            let _ = tokio::fs::remove_file(src_path).await;
            Ok(json!(filename))
        }
        "export_local_backup" => Ok(JsonValue::Null),

        "save_webdav_config" => {
            let url = args.get("url").and_then(JsonValue::as_str).unwrap_or("");
            let username = args
                .get("username")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let password = args
                .get("password")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            {
                let mut v = state.verge.write().await;
                v.insert("webdav_url".to_owned(), json!(url));
                v.insert("webdav_username".to_owned(), json!(username));
                v.insert("webdav_password".to_owned(), json!(password));
            }
            state.save_verge().await?;
            state
                .events
                .emit("verge://refresh-verge-config", JsonValue::Null);
            Ok(JsonValue::Null)
        }
        "create_webdav_backup" => {
            let client = build_webdav_client(state).await?;
            let filename = format!(
                "dsm-backup-{}.zip",
                chrono::Local::now().format("%Y-%m-%d_%H-%M-%S")
            );
            let tmp_zip = state.staging_dir().join(&filename);
            write_backup_zip(state, &tmp_zip)?;
            let bytes = tokio::fs::read(&tmp_zip).await?;
            let _ = tokio::fs::remove_file(&tmp_zip).await;
            client.put(&filename, bytes).await?;
            Ok(JsonValue::Null)
        }
        "list_webdav_backup" => {
            let client = build_webdav_client(state).await?;
            let list = client.list("", reqwest_dav::Depth::Number(1)).await?;
            let files: Vec<JsonValue> = list
                .into_iter()
                .filter_map(|entry| match entry {
                    reqwest_dav::list_cmd::ListEntity::File(f) => {
                        if !f.href.to_ascii_lowercase().ends_with(".zip") {
                            return None;
                        }
                        Some(json!({
                            "href": f.href,
                            "last_modified": f.last_modified.to_rfc3339(),
                        }))
                    }
                    _ => None,
                })
                .collect();
            Ok(json!(files))
        }
        "delete_webdav_backup" => {
            let filename = sanitize_filename(
                args.get("filename")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(""),
            );
            let client = build_webdav_client(state).await?;
            client.delete(&filename).await?;
            Ok(JsonValue::Null)
        }
        "restore_webdav_backup" => {
            let filename = sanitize_filename(
                args.get("filename")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(""),
            );
            let client = build_webdav_client(state).await?;
            let resp = client.get(&filename).await?;
            let bytes = resp.bytes().await?;
            let tmp_zip = state.staging_dir().join(format!("webdav-restore-{filename}"));
            tokio::fs::write(&tmp_zip, &bytes).await?;
            let res = restore_backup_zip(state, &tmp_zip).await;
            let _ = tokio::fs::remove_file(&tmp_zip).await;
            res?;
            Ok(JsonValue::Null)
        }

        other => {
            log::debug!("Unhandled command '{other}' -> returning null");
            Ok(JsonValue::Null)
        }
    }
}

pub async fn update_profile_by_uid(
    state: &Arc<AppState>,
    uid: &str,
    override_opt: Option<PrfOption>,
) -> Result<()> {
    let (raw_url, merged_opt) = {
        let profiles = state.profiles.read().await;
        let item = profiles.get_item(uid)?;
        if item.itype.as_deref() != Some("remote") {
            return Ok(());
        }
        let url = item
            .url
            .clone()
            .context("remote profile has no subscription URL")?;
        let opt = PrfOption::merge(item.option.as_ref(), override_opt.as_ref())
            .or_else(|| item.option.clone());
        (url, opt)
    };

    state
        .events
        .emit("profile-update-started", json!({ "uid": uid }));

    let fetch_res = state
        .fetch_remote_subscription(raw_url.as_str(), merged_opt.as_ref())
        .await;

    let (_, _, extra, interval, home, body) = match fetch_res {
        Ok(ok) => ok,
        Err(err) => {
            state
                .events
                .emit("profile-update-completed", json!({ "uid": uid }));
            return Err(err);
        }
    };

    let is_current = {
        let mut profiles = state.profiles.write().await;
        let is_curr = profiles.current.as_deref() == Some(uid);
        if let Ok(item) = profiles.get_item_mut(uid) {
            if let Some(f) = item.file.as_deref() {
                tokio::fs::write(state.profiles_dir().join(f), body.as_str()).await?;
            }
            item.extra = extra;
            if home.is_some() {
                item.home = home;
            }
            item.updated = Some(chrono::Local::now().timestamp() as usize);
            if let Some(opt) = merged_opt {
                let mut next_opt = opt;
                if next_opt.update_interval.is_none() && interval.is_some() {
                    next_opt.update_interval = interval;
                }
                item.option = Some(next_opt);
            }
        }
        is_curr
    };

    state.save_profiles().await?;
    if is_current {
        let _ = state.regenerate_and_apply(false).await;
    }
    state
        .events
        .emit("profile-update-completed", json!({ "uid": uid }));
    state
        .events
        .emit("verge://refresh-profiles", JsonValue::Null);
    Ok(())
}

fn write_backup_zip(state: &AppState, dest_zip: &Path) -> Result<()> {
    let file = File::create(dest_zip)?;
    let mut writer = BackupWriter::new(file)?;

    for root_file in ["verge.yaml", "clash.yaml", "profiles.yaml", "dns_config.yaml"] {
        let p = state.data_dir.join(root_file);
        if p.exists() {
            let bytes = std::fs::read(&p)?;
            writer.start_file(root_file)?.write_all(&bytes)?;
        }
    }

    if let Ok(rd) = std::fs::read_dir(state.profiles_dir()) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file()
                && let Some(fname) = p.file_name().and_then(|s| s.to_str())
            {
                let bytes = std::fs::read(&p)?;
                writer.start_profile(fname)?.write_all(&bytes)?;
            }
        }
    }
    writer.finish()?;
    Ok(())
}

async fn restore_backup_zip(state: &Arc<AppState>, zip_path: &Path) -> Result<()> {
    if !zip_path.exists() {
        bail!("Backup archive does not exist");
    }
    let zip_path_owned = zip_path.to_path_buf();
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let file = File::open(&zip_path_owned)?;
        let mut archive = ZipArchive::new(file)?;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            if entry.is_dir() {
                continue;
            }
            let raw_name: String = entry.name()?.into_owned();
            let dest = if let Some(prof_rel) = raw_name.strip_prefix("profiles/") {
                let clean = sanitize_filename(prof_rel);
                if clean.is_empty() {
                    continue;
                }
                data_dir.join("profiles").join(clean)
            } else if matches!(
                raw_name.as_str(),
                "verge.yaml" | "clash.yaml" | "profiles.yaml" | "dns_config.yaml"
            ) {
                data_dir.join(&raw_name)
            } else {
                continue;
            };
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            std::fs::write(dest, buf)?;
        }
        Ok(())
    })
    .await??;

    // Reload restored YAML state in memory
    if let Ok(raw) = tokio::fs::read_to_string(state.data_dir.join("verge.yaml")).await
        && let Ok(y) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&raw)
        && let Ok(j) = serde_json::to_value(y)
        && let Some(mut map) = j.as_object().cloned()
    {
        map.insert("enable_tun_mode".to_owned(), json!(false));
        map.insert("enable_system_proxy".to_owned(), json!(false));
        *state.verge.write().await = map;
    }
    if let Ok(raw) = tokio::fs::read_to_string(state.data_dir.join("clash.yaml")).await
        && let Ok(mut m) = serde_yaml_ng::from_str::<Mapping>(&raw)
    {
        let (ctrl_k, ctrl_v) = state.mihomo.client.controller_yaml_entry();
        m.insert(ctrl_k.into(), ctrl_v.into());
        *state.clash.write().await = m;
    }
    if let Ok(raw) = tokio::fs::read_to_string(state.data_dir.join("profiles.yaml")).await
        && let Ok(p) = serde_yaml_ng::from_str::<clash_verge_profile::IProfiles>(&raw)
    {
        *state.profiles.write().await = p;
    }

    let _ = state.regenerate_and_apply(false).await;
    state
        .events
        .emit("verge://refresh-verge-config", JsonValue::Null);
    state
        .events
        .emit("verge://refresh-profiles", JsonValue::Null);
    Ok(())
}

async fn build_webdav_client(state: &AppState) -> Result<reqwest_dav::Client> {
    let v = state.verge.read().await;
    let url = v
        .get("webdav_url")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .context("WebDAV URL is not configured")?
        .to_owned();
    let user = v
        .get("webdav_username")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_owned();
    let pass = v
        .get("webdav_password")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_owned();
    drop(v);

    let client = reqwest_dav::ClientBuilder::new()
        .set_host(url)
        .set_auth(reqwest_dav::Auth::Basic(user, pass))
        .build()?;
    Ok(client)
}
