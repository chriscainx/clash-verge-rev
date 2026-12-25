use crate::mihomo::MihomoSupervisor;
use anyhow::{Context as _, Result, bail};
use clash_verge_config_render::{
    ChainItem, ChainType, ITEM_SCRIPT, RenderChain, RenderProfile, RenderSettings, RenderedConfig, ResultLog, SeqMap,
    mihomo_yaml, render,
};
use clash_verge_dns_policy::{DnsOverrideState, ProfileDnsSettings, dns_override_source};
use clash_verge_profile::{CompanionKind, IProfiles, PrfExtra, PrfItem, PrfOption, PrfSelected, ProxyChain};
use clash_verge_proxy_view::{
    DelayHistory, ProviderSnapshot, ProxyCapabilities, ProxyProviderVehicleType, ProxySnapshot, ProxySubscriptionInfo,
    ProxyViewInput, ProxyViewV1, runtime_groups,
};
use clash_verge_subscription::{decode_subscription, parse_subscription_url};
use network_interface::NetworkInterfaceConfig as _;
use parking_lot::Mutex;
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value as YamlValue};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::RwLock;
use tristr::alias::String as TriString;

pub const DEFAULT_MIXED_PORT: u16 = 7897;

pub const ITEM_LOCAL_TEMPLATE: &str =
    "# Profile Template for Clash Verge\n\nproxies: []\n\nproxy-groups: []\n\nrules: []\n";
pub const ITEM_MERGE_TEMPLATE: &str =
    "# Profile Enhancement Merge Template for Clash Verge\n\nprofile:\n  store-selected: true\n";
pub const ITEM_MERGE_EMPTY_TEMPLATE: &str = "# Profile Enhancement Merge Template for Clash Verge\n\n";
pub const ITEM_RULES_TEMPLATE: &str =
    "# Profile Enhancement Rules Template for Clash Verge\n\nprepend: []\n\nappend: []\n\ndelete: []\n";
pub const ITEM_PROXIES_TEMPLATE: &str =
    "# Profile Enhancement Proxies Template for Clash Verge\n\nprepend: []\n\nappend: []\n\ndelete: []\n";
pub const ITEM_GROUPS_TEMPLATE: &str =
    "# Profile Enhancement Groups Template for Clash Verge\n\nprepend: []\n\nappend: []\n\ndelete: []\n";

fn local_proxy_endpoint(port: u16) -> String {
    let mut s = String::from("http");
    s.push_str("://127.0.0.1:");
    s.push_str(&port.to_string());
    s
}

pub fn parse_profile_mapping(raw: &str) -> Mapping {
    mihomo_yaml::parse_profile(raw)
        .and_then(|p| p.into_mapping())
        .ok()
        .flatten()
        .or_else(|| serde_yaml_ng::from_str::<Mapping>(raw).ok())
        .unwrap_or_default()
}

/// Strips root-only Linux socket / netfilter directives and privileged (<1024) DNS listeners
/// from rendered configs so unprivileged `run-as: package` execution on Synology DSM 7.2+
/// (including Linux 4.4 kernels on DS920+) never hits `EPERM` or `:53` bind failures.
fn sanitize_unprivileged_dsm_config(config: &mut Mapping) {
    if let Some(tun_map) = config.get_mut("tun").and_then(YamlValue::as_mapping_mut) {
        tun_map.insert("enable".into(), false.into());
    }
    for root_only_key in [
        "routing-mark",
        "interface-name",
        "ebpf",
        "auto-redir",
        "redir-port",
        "tproxy-port",
    ] {
        config.remove(root_only_key);
    }

    if let Some(dns_map) = config.get_mut("dns").and_then(YamlValue::as_mapping_mut)
        && let Some(listen_str) = dns_map.get("listen").and_then(YamlValue::as_str)
    {
        let privileged_port = listen_str
            .rsplit_once(':')
            .and_then(|(_, p)| p.trim().parse::<u16>().ok())
            .is_some_and(|port| port < 1024);
        if privileged_port {
            dns_map.remove("listen");
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DispatchedEvent {
    pub seq: u64,
    pub event: String,
    pub payload: serde_json::Value,
}

pub struct EventBus {
    seq: AtomicU64,
    ring: Mutex<VecDeque<DispatchedEvent>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self {
            seq: AtomicU64::new(1),
            ring: Mutex::new(VecDeque::with_capacity(256)),
        }
    }
}

impl EventBus {
    pub fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed).saturating_sub(1)
    }

    pub fn emit(&self, event: impl Into<String>, payload: serde_json::Value) -> DispatchedEvent {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let item = DispatchedEvent {
            seq,
            event: event.into(),
            payload,
        };
        let mut ring = self.ring.lock();
        if ring.len() >= 256 {
            ring.pop_front();
        }
        ring.push_back(item.clone());
        item
    }

    pub fn since(&self, cursor: u64) -> (u64, Vec<DispatchedEvent>) {
        let ring = self.ring.lock();
        let latest = ring.back().map_or(cursor, |e| e.seq);
        let items = ring.iter().filter(|e| e.seq > cursor).cloned().collect();
        (latest, items)
    }
}

#[derive(Default)]
pub struct RuntimeSnapshot {
    pub config: Option<Mapping>,
    pub yaml: String,
    pub logs: HashMap<TriString, ResultLog>,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub started_at: Instant,
    pub verge: RwLock<serde_json::Map<String, serde_json::Value>>,
    pub clash: RwLock<Mapping>,
    pub profiles: RwLock<IProfiles>,
    pub runtime: RwLock<RuntimeSnapshot>,
    pub events: EventBus,
    pub mihomo: Arc<MihomoSupervisor>,
    pub discarded_keys_notice: Mutex<Option<String>>,
    pub dns_override_notice: Mutex<bool>,
}

pub fn make_uid(prefix: &str) -> TriString {
    const ALPHABET: [char; 36] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l',
        'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
    ];
    format!("{prefix}{}", nanoid::nanoid!(11, &ALPHABET)).into()
}

impl AppState {
    pub async fn bootstrap(data_dir: PathBuf, bin_dir: PathBuf) -> Result<Arc<Self>> {
        tokio::fs::create_dir_all(data_dir.join("profiles")).await?;
        tokio::fs::create_dir_all(data_dir.join("backups")).await?;
        tokio::fs::create_dir_all(data_dir.join("icons")).await?;
        tokio::fs::create_dir_all(data_dir.join("logs")).await?;
        tokio::fs::create_dir_all(data_dir.join("staging")).await?;

        let mihomo = MihomoSupervisor::new(data_dir.clone(), bin_dir.clone());
        let verge_map = Self::load_or_init_verge(&data_dir).await?;
        let mixed_port = verge_map
            .get("verge_mixed_port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(DEFAULT_MIXED_PORT);

        let clash_map = Self::load_or_init_clash(&data_dir, mixed_port, &mihomo).await?;
        let profiles = Self::load_or_init_profiles(&data_dir).await?;

        let state = Arc::new(Self {
            data_dir,
            bin_dir,
            started_at: Instant::now(),
            verge: RwLock::new(verge_map),
            clash: RwLock::new(clash_map),
            profiles: RwLock::new(profiles),
            runtime: RwLock::new(RuntimeSnapshot::default()),
            events: EventBus::default(),
            mihomo,
            discarded_keys_notice: Mutex::new(None),
            dns_override_notice: Mutex::new(false),
        });

        if let Err(err) = state.regenerate_and_apply(false).await {
            log::warn!("Initial core startup deferred or failed: {err:#}");
        }

        Self::spawn_subscription_scheduler(Arc::clone(&state));
        Ok(state)
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.data_dir.join("profiles")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.data_dir.join("backups")
    }

    pub fn icons_dir(&self) -> PathBuf {
        self.data_dir.join("icons")
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.data_dir.join("staging")
    }

    pub fn runtime_yaml_path(&self) -> PathBuf {
        self.data_dir.join("clash-verge-runtime.yaml")
    }

    pub fn dns_config_path(&self) -> PathBuf {
        self.data_dir.join("dns_config.yaml")
    }

    async fn load_or_init_verge(data_dir: &Path) -> Result<serde_json::Map<String, serde_json::Value>> {
        let path = data_dir.join("verge.yaml");
        let mut map = if path.exists() {
            let raw = tokio::fs::read_to_string(&path).await?;
            let yaml_val: YamlValue = serde_yaml_ng::from_str(&raw).unwrap_or(YamlValue::Null);
            serde_json::to_value(yaml_val)?.as_object().cloned().unwrap_or_default()
        } else {
            serde_json::Map::new()
        };

        map.entry("verge_mixed_port")
            .or_insert_with(|| serde_json::json!(DEFAULT_MIXED_PORT));
        map.insert("enable_tun_mode".to_owned(), serde_json::json!(false));
        map.insert("enable_system_proxy".to_owned(), serde_json::json!(false));
        map.insert("enable_proxy_guard".to_owned(), serde_json::json!(false));
        map.insert("enable_auto_launch".to_owned(), serde_json::json!(false));
        map.entry("enable_builtin_enhanced")
            .or_insert_with(|| serde_json::json!(true));
        map.entry("clash_core")
            .or_insert_with(|| serde_json::json!("verge-mihomo"));
        map.entry("language").or_insert_with(|| serde_json::json!("zh"));
        map.entry("theme_mode").or_insert_with(|| serde_json::json!("system"));
        map.entry("traffic_graph").or_insert_with(|| serde_json::json!(true));
        map.entry("enable_memory_usage")
            .or_insert_with(|| serde_json::json!(true));

        let yaml = serde_yaml_ng::to_string(&map)?;
        tokio::fs::write(&path, yaml).await?;
        Ok(map)
    }

    async fn load_or_init_clash(data_dir: &Path, mixed_port: u16, mihomo: &MihomoSupervisor) -> Result<Mapping> {
        let path = data_dir.join("clash.yaml");
        let mut mapping = if path.exists() {
            let raw = tokio::fs::read_to_string(&path).await?;
            serde_yaml_ng::from_str::<Mapping>(&raw).unwrap_or_default()
        } else {
            Mapping::new()
        };

        mapping.insert("mixed-port".into(), mixed_port.into());
        mapping.entry("socks-port".into()).or_insert_with(|| 7898.into());
        mapping.entry("port".into()).or_insert_with(|| 7899.into());
        mapping.entry("redir-port".into()).or_insert_with(|| 7895.into());
        mapping.entry("tproxy-port".into()).or_insert_with(|| 7896.into());
        mapping.entry("allow-lan".into()).or_insert_with(|| true.into());
        mapping.entry("bind-address".into()).or_insert_with(|| "*".into());
        mapping.entry("mode".into()).or_insert_with(|| "rule".into());
        mapping.entry("log-level".into()).or_insert_with(|| "info".into());
        mapping.entry("ipv6".into()).or_insert_with(|| false.into());
        mapping.entry("unified-delay".into()).or_insert_with(|| true.into());
        mapping.insert("external-controller".into(), "".into());
        mapping.insert("secret".into(), "".into());

        let (ctrl_key, ctrl_val) = mihomo.client.controller_yaml_entry();
        mapping.insert(ctrl_key.into(), ctrl_val.into());

        let yaml = serde_yaml_ng::to_string(&mapping)?;
        tokio::fs::write(&path, yaml).await?;
        Ok(mapping)
    }

    async fn load_or_init_profiles(data_dir: &Path) -> Result<IProfiles> {
        let path = data_dir.join("profiles.yaml");
        let profiles_dir = data_dir.join("profiles");
        let mut profiles = if path.exists() {
            let raw = tokio::fs::read_to_string(&path).await?;
            serde_yaml_ng::from_str::<IProfiles>(&raw).unwrap_or_default()
        } else {
            IProfiles::default()
        };

        let now = chrono::Local::now().timestamp() as usize;
        let items = profiles.items.get_or_insert_with(Vec::new);

        if !items.iter().any(|i| i.uid.as_deref() == Some("Merge")) {
            let merge_file = profiles_dir.join("Merge.yaml");
            if !merge_file.exists() {
                tokio::fs::write(&merge_file, ITEM_MERGE_TEMPLATE).await?;
            }
            let mut item = PrfItem::companion(CompanionKind::Merge, "Merge".into(), now, ITEM_MERGE_TEMPLATE.into());
            item.name = Some("Global Merge".into());
            item.file = Some("Merge.yaml".into());
            item.file_data = None;
            items.push(item);
        }

        if !items.iter().any(|i| i.uid.as_deref() == Some("Script")) {
            let script_file = profiles_dir.join("Script.js");
            if !script_file.exists() {
                tokio::fs::write(&script_file, ITEM_SCRIPT).await?;
            }
            let mut item = PrfItem::companion(CompanionKind::Script, "Script".into(), now, ITEM_SCRIPT.into());
            item.name = Some("Global Script".into());
            item.file = Some("Script.js".into());
            item.file_data = None;
            items.push(item);
        }

        if !items
            .iter()
            .any(|i| matches!(i.itype.as_deref(), Some("local" | "remote")))
        {
            let default_uid: TriString = make_uid("L");
            let file_name = format!("{default_uid}.yaml");
            tokio::fs::write(profiles_dir.join(&file_name), ITEM_LOCAL_TEMPLATE).await?;
            let source = PrfItem {
                name: Some("Default Local".into()),
                ..PrfItem::default()
            };
            let mut local_item = PrfItem::local(
                default_uid.clone(),
                &source,
                PrfOption::default(),
                now,
                ITEM_LOCAL_TEMPLATE.into(),
            );
            local_item.file_data = None;
            items.push(local_item);
            profiles.current = Some(default_uid);
        }

        let yaml = serde_yaml_ng::to_string(&profiles)?;
        tokio::fs::write(&path, yaml).await?;
        Ok(profiles)
    }

    pub async fn save_verge(&self) -> Result<()> {
        let guard = self.verge.read().await;
        let yaml = serde_yaml_ng::to_string(&*guard)?;
        tokio::fs::write(self.data_dir.join("verge.yaml"), yaml).await?;
        Ok(())
    }

    pub async fn save_clash(&self) -> Result<()> {
        let guard = self.clash.read().await;
        let yaml = serde_yaml_ng::to_string(&*guard)?;
        tokio::fs::write(self.data_dir.join("clash.yaml"), yaml).await?;
        Ok(())
    }

    pub async fn save_profiles(&self) -> Result<()> {
        let guard = self.profiles.read().await;
        let yaml = serde_yaml_ng::to_string(&*guard)?;
        tokio::fs::write(self.data_dir.join("profiles.yaml"), yaml).await?;
        Ok(())
    }

    pub async fn current_mixed_port(&self) -> u16 {
        self.verge
            .read()
            .await
            .get("verge_mixed_port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(DEFAULT_MIXED_PORT)
    }

    pub async fn current_core_name(&self) -> String {
        self.verge
            .read()
            .await
            .get("clash_core")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("verge-mihomo")
            .to_owned()
    }

    pub fn run_state_json(&self) -> serde_json::Value {
        let mode = if self.mihomo.telemetry.is_running() {
            "Sidecar"
        } else {
            "NotRunning"
        };
        serde_json::json!({
            "mode": mode,
            "service": "notInstalled",
            "serviceUnavailableReason": "DSM 7.2+ package runs in unprivileged Sidecar mode (:7897)",
            "pendingAction": null,
            "sidecarAllowed": true,
            "isAdmin": false,
            "opInFlight": false,
            "serviceUsable": false,
            "tunCapable": false,
            "serviceNeedsAttention": false,
        })
    }

    async fn load_chain_item(&self, item: Option<&PrfItem>) -> Option<Arc<ChainItem>> {
        let item = item?;
        let itype = item.itype.as_ref()?.as_str();
        let file = item.file.as_ref()?.as_str();
        let path = self.profiles_dir().join(file);
        let raw = tokio::fs::read_to_string(&path).await.ok()?;
        let data = match itype {
            "script" => ChainType::Script(raw.into()),
            "merge" => ChainType::Merge(parse_profile_mapping(&raw)),
            "rules" => ChainType::Rules(serde_yaml_ng::from_str::<SeqMap>(&raw).ok()?),
            "proxies" => ChainType::Proxies(serde_yaml_ng::from_str::<SeqMap>(&raw).ok()?),
            "groups" => ChainType::Groups(serde_yaml_ng::from_str::<SeqMap>(&raw).ok()?),
            _ => return None,
        };
        Some(Arc::new(ChainItem {
            uid: item.uid.clone().unwrap_or_default(),
            data,
        }))
    }

    pub async fn render_current_config(&self) -> Result<(Mapping, HashMap<TriString, ResultLog>)> {
        let profiles = self.profiles.read().await.clone();
        let current_uid = profiles.current.clone().unwrap_or_default();

        let (current_map, current_name, chain, current_item_opt) = if current_uid.is_empty() {
            (Mapping::new(), TriString::default(), RenderChain::default(), None)
        } else if let Ok(item) = profiles.get_item(&current_uid) {
            let file_path = self.profiles_dir().join(item.file.as_deref().unwrap_or_default());
            let raw = tokio::fs::read_to_string(&file_path).await.unwrap_or_default();
            let parsed = parse_profile_mapping(&raw);
            let [merge_uid, script_uid, rules_uid, proxies_uid, groups_uid] = item.chain_refs();
            let chain = RenderChain {
                merge_item: self.load_chain_item(profiles.get_item(merge_uid).ok()).await,
                script_item: self.load_chain_item(profiles.get_item(script_uid).ok()).await,
                rules_item: self.load_chain_item(profiles.get_item(rules_uid).ok()).await,
                proxies_item: self.load_chain_item(profiles.get_item(proxies_uid).ok()).await,
                groups_item: self.load_chain_item(profiles.get_item(groups_uid).ok()).await,
                global_merge: self.load_chain_item(profiles.get_item("Merge").ok()).await,
                global_script: self.load_chain_item(profiles.get_item("Script").ok()).await,
            };
            (parsed, item.name.clone().unwrap_or_default(), chain, Some(item.clone()))
        } else {
            (Mapping::new(), TriString::default(), RenderChain::default(), None)
        };

        let verge_guard = self.verge.read().await;
        let enable_builtin = verge_guard
            .get("enable_builtin_enhanced")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let socks_enabled = verge_guard
            .get("verge_socks_enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let http_enabled = verge_guard
            .get("verge_http_enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let mixed_port = verge_guard
            .get("verge_mixed_port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(DEFAULT_MIXED_PORT);
        let global_dns_enabled = verge_guard
            .get("enable_dns_settings")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let profile_dns = verge_guard
            .get("profile_dns_settings")
            .and_then(|m| m.get(current_uid.as_str()))
            .and_then(|v| serde_json::from_value::<ProfileDnsSettings>(v.clone()).ok())
            .unwrap_or(ProfileDnsSettings {
                enabled: global_dns_enabled,
                confirmation: None,
            });
        drop(verge_guard);

        let mut clash_config = self.clash.read().await.clone();
        clash_config.insert("mixed-port".into(), mixed_port.into());
        clash_config.entry("socks-port".into()).or_insert_with(|| 7898.into());
        clash_config.entry("port".into()).or_insert_with(|| 7899.into());
        clash_config.entry("redir-port".into()).or_insert_with(|| 7895.into());
        clash_config.entry("tproxy-port".into()).or_insert_with(|| 7896.into());
        clash_config.insert("external-controller".into(), "".into());
        clash_config.insert("secret".into(), "".into());
        let (ctrl_key, ctrl_val) = self.mihomo.client.controller_yaml_entry();
        clash_config.insert(ctrl_key.into(), ctrl_val.clone().into());

        let dns_source = dns_override_source(&current_uid, &current_map).unwrap_or(None);
        let dns_state = DnsOverrideState::new(&current_uid, dns_source, profile_dns);
        if dns_state.auto_disabled() {
            *self.dns_override_notice.lock() = true;
        }
        let dns_config = if dns_state.enabled() && self.dns_config_path().exists() {
            tokio::fs::read_to_string(self.dns_config_path())
                .await
                .ok()
                .map(|s| parse_profile_mapping(&s))
        } else {
            None
        };

        let render_settings = RenderSettings {
            compute_prepend_end: false,
            clash_config,
            enable_tun: false,
            enable_builtin,
            socks_enabled,
            http_enabled,
            enable_external_controller: false,
            #[cfg(not(target_os = "windows"))]
            redir_enabled: false,
            #[cfg(target_os = "linux")]
            tproxy_enabled: false,
        };

        let render_profile = RenderProfile::new(current_map, current_name, chain);
        let RenderedConfig {
            mut config,
            logs,
            discarded_keys,
            ..
        } = render(
            render_profile,
            render_settings,
            dns_config,
            clash_verge_profile_script::execute,
        )
        .await;

        if let Some(ref item) = current_item_opt {
            apply_proxy_chains(&mut config, item);
        }

        config.insert(ctrl_key.into(), ctrl_val.into());
        config.insert("external-controller".into(), "".into());
        config.insert("secret".into(), "".into());
        config.insert("mixed-port".into(), mixed_port.into());
        config.entry("allow-lan".into()).or_insert_with(|| true.into());
        config.entry("bind-address".into()).or_insert_with(|| "*".into());
        sanitize_unprivileged_dsm_config(&mut config);

        if !discarded_keys.is_empty() {
            let joined = discarded_keys.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
            *self.discarded_keys_notice.lock() = Some(joined);
        }

        Ok((config, logs))
    }

    pub async fn regenerate_and_apply(&self, validate_first: bool) -> Result<serde_json::Value> {
        let (config, logs) = self.render_current_config().await?;
        let yaml = serde_yaml_ng::to_string(&config)?;

        let runtime_path = self.runtime_yaml_path();
        if validate_first {
            let tmp_path = self.data_dir.join("clash-verge-validate.yaml");
            tokio::fs::write(&tmp_path, &yaml).await?;
            let core_name = self.current_core_name().await;
            if let Err(detail) = self.mihomo.validate_config(&core_name, &tmp_path).await {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Ok(serde_json::json!({
                    "status": "invalid",
                    "kind": "coreRejected",
                    "message": detail,
                }));
            }
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }

        tokio::fs::write(&runtime_path, &yaml).await?;
        {
            let mut rt = self.runtime.write().await;
            rt.config = Some(config);
            rt.yaml = yaml;
            rt.logs = logs;
        }

        let core_name = self.current_core_name().await;
        if let Err(err) = self.mihomo.start_or_reload(&core_name, &runtime_path).await {
            self.events.emit("verge://run-state-changed", self.run_state_json());
            return Err(err);
        }
        self.restore_selected_nodes().await;

        self.events.emit("verge://run-state-changed", self.run_state_json());
        self.events
            .emit("verge://refresh-clash-config", serde_json::Value::Null);
        self.events
            .emit("verge://refresh-proxy-config", serde_json::Value::Null);

        Ok(serde_json::json!({ "status": "valid" }))
    }

    pub async fn restore_selected_nodes(&self) {
        let selected_list: Vec<PrfSelected> = {
            let profiles = self.profiles.read().await;
            let Some(uid) = profiles.current.as_deref() else {
                return;
            };
            profiles
                .get_item(uid)
                .ok()
                .and_then(|item| item.selected.clone())
                .unwrap_or_default()
        };

        for entry in selected_list {
            let (Some(group), Some(now)) = (entry.name.as_deref(), entry.now.as_deref()) else {
                continue;
            };
            let encoded = percent_encoding::utf8_percent_encode(group, percent_encoding::NON_ALPHANUMERIC).to_string();
            let _ = self
                .mihomo
                .client
                .put_json(&format!("/proxies/{encoded}"), &serde_json::json!({ "name": now }))
                .await;
        }
    }

    pub async fn append_companions(&self, mut options: PrfOption) -> Result<PrfOption> {
        let now = chrono::Local::now().timestamp() as usize;
        let specs: [(&mut Option<TriString>, CompanionKind, &str, &str); 5] = [
            (&mut options.merge, CompanionKind::Merge, "m", ITEM_MERGE_EMPTY_TEMPLATE),
            (&mut options.script, CompanionKind::Script, "s", ITEM_SCRIPT),
            (&mut options.rules, CompanionKind::Rules, "r", ITEM_RULES_TEMPLATE),
            (&mut options.proxies, CompanionKind::Proxies, "p", ITEM_PROXIES_TEMPLATE),
            (&mut options.groups, CompanionKind::Groups, "g", ITEM_GROUPS_TEMPLATE),
        ];

        let mut profiles = self.profiles.write().await;
        for (slot, kind, prefix, tmpl) in specs {
            if slot.is_none() {
                let uid = make_uid(prefix);
                let mut comp = PrfItem::companion(kind, uid.clone(), now, tmpl.into());
                if let Some(file_name) = comp.file.as_deref() {
                    tokio::fs::write(self.profiles_dir().join(file_name), tmpl).await?;
                }
                comp.file_data = None;
                profiles.append_item(&comp);
                *slot = Some(uid);
            }
        }
        drop(profiles);
        self.save_profiles().await?;
        Ok(options)
    }

    pub async fn build_http_client(&self, option: Option<&PrfOption>) -> Result<reqwest::Client> {
        let timeout_secs = option.and_then(|o| o.timeout_seconds).unwrap_or(20);
        let accept_invalid = option.is_some_and(|o| o.danger_accept_invalid_certs.unwrap_or(false));
        let ua = option
            .and_then(|o| o.user_agent.as_deref())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("clash-verge/v2.6.1");

        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .danger_accept_invalid_certs(accept_invalid)
            .user_agent(ua);

        let use_self_proxy = option.and_then(|o| o.self_proxy).unwrap_or(false);
        let use_with_proxy = option.and_then(|o| o.with_proxy).unwrap_or(false);
        let own_port = self.current_mixed_port().await;

        if use_self_proxy && self.mihomo.telemetry.is_running() {
            builder = builder.proxy(reqwest::Proxy::all(local_proxy_endpoint(own_port))?);
        } else if use_with_proxy {
            if let Some(sys_proxy_url) = read_dsm_external_proxy(Some(own_port)) {
                if let Ok(p) = reqwest::Proxy::all(&sys_proxy_url) {
                    builder = builder.proxy(p);
                }
            } else if self.mihomo.telemetry.is_running() {
                builder = builder.proxy(reqwest::Proxy::all(local_proxy_endpoint(own_port))?);
            } else {
                builder = builder.no_proxy();
            }
        } else {
            builder = builder.no_proxy();
        }

        Ok(builder.build()?)
    }

    pub async fn fetch_remote_subscription(
        &self,
        raw_url: &str,
        option: Option<&PrfOption>,
    ) -> Result<(
        url::Url,
        Option<String>,
        Option<PrfExtra>,
        Option<u64>,
        Option<TriString>,
        TriString,
    )> {
        let parsed_url =
            parse_subscription_url(raw_url).map_err(|e| anyhow::anyhow!("Invalid subscription URL: {e}"))?;

        let client = self.build_http_client(option).await?;
        let resp = match client.get(parsed_url.as_str()).send().await {
            Ok(r) => r,
            Err(first_err) => {
                if self.mihomo.telemetry.is_running() && !option.and_then(|o| o.self_proxy).unwrap_or(false) {
                    let mut fallback_opt = option.cloned().unwrap_or_default();
                    fallback_opt.self_proxy = Some(true);
                    let proxy_client = self.build_http_client(Some(&fallback_opt)).await?;
                    proxy_client
                        .get(parsed_url.as_str())
                        .send()
                        .await
                        .with_context(|| format!("Subscription download failed: {first_err}"))?
                } else {
                    return Err(first_err.into());
                }
            }
        };

        if !resp.status().is_success() {
            bail!("Subscription server returned HTTP {}", resp.status());
        }

        let headers = resp.headers().clone();
        let text = resp.text().await?;
        let doc = decode_subscription(&parsed_url, &headers, &text)
            .map_err(|e| anyhow::anyhow!("Subscription decode failed: {e}"))?;

        let extra = doc.usage.map(|u| PrfExtra {
            upload: u.upload,
            download: u.download,
            total: u.total,
            expire: u.expire,
        });
        let home = doc.home.map(TriString::from);
        let body: TriString = doc.body.into();

        Ok((parsed_url, doc.filename, extra, doc.update_interval_minutes, home, body))
    }

    pub async fn build_proxy_view(&self) -> Result<ProxyViewV1> {
        let config_guard = self.runtime.read().await;
        let (runtime_group_order, group_scopes) = runtime_groups(config_guard.config.as_ref());
        drop(config_guard);

        let (proxies_res, providers_res) = tokio::join!(
            self.mihomo.client.get_json("/proxies"),
            self.mihomo.client.get_json("/providers/proxies"),
        );
        let proxies_val = proxies_res?;

        let mut proxies_map = HashMap::new();
        if let Some(obj) = proxies_val.get("proxies").and_then(serde_json::Value::as_object) {
            for (name, p) in obj {
                proxies_map.insert(name.as_str().into(), parse_proxy_snapshot(name, p));
            }
        }

        let providers_map = providers_res.ok().and_then(|prov_val| {
            let obj = prov_val.get("providers")?.as_object()?;
            let mut map = BTreeMap::new();
            for (name, prov) in obj {
                if let Some(snap) = parse_provider_snapshot(prov) {
                    map.insert(name.as_str().into(), snap);
                }
            }
            Some(map)
        });

        Ok(ProxyViewInput {
            runtime_group_order,
            group_scopes,
            proxies: proxies_map,
            providers: providers_map,
        }
        .into_view())
    }

    fn spawn_subscription_scheduler(state: Arc<Self>) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let now_sec = chrono::Local::now().timestamp() as u64;
                let due_uids: Vec<String> = {
                    let profiles = state.profiles.read().await;
                    profiles
                        .items
                        .iter()
                        .flatten()
                        .filter_map(|item| {
                            if item.itype.as_deref() != Some("remote") {
                                return None;
                            }
                            let opt = item.option.as_ref()?;
                            if opt.allow_auto_update == Some(false) {
                                return None;
                            }
                            let interval_min = opt.update_interval.filter(|&m| m > 0)?;
                            let updated = item.updated.unwrap_or(0) as u64;
                            if now_sec >= updated.saturating_add(interval_min * 60) {
                                item.uid.as_ref().map(|u| u.to_string())
                            } else {
                                None
                            }
                        })
                        .collect()
                };

                for uid in due_uids {
                    let _ = crate::commands::update_profile_by_uid(&state, &uid, None).await;
                }
            }
        });
    }
}

fn is_self_nas_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" || trimmed == "::1" || trimmed == "0.0.0.0" {
        return true;
    }
    if let Ok(ifaces) = network_interface::NetworkInterface::show() {
        for ni in ifaces {
            for addr in ni.addr {
                let ip = match addr {
                    network_interface::Addr::V4(v4) => v4.ip.to_string(),
                    network_interface::Addr::V6(v6) => v6.ip.to_string(),
                };
                if ip == trimmed {
                    return true;
                }
            }
        }
    }
    false
}

pub fn read_dsm_external_proxy(exclude_own_port: Option<u16>) -> Option<String> {
    let content = std::fs::read_to_string("/etc/proxy.conf").ok()?;
    let mut enabled = false;
    let mut host = String::new();
    let mut port = String::new();
    for line in content.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"');
            match k.trim() {
                "proxy_enabled" => enabled = v.eq_ignore_ascii_case("yes") || v == "1",
                "http_host" | "https_host" if host.is_empty() && !v.is_empty() => {
                    host = v.to_owned();
                }
                "http_port" | "https_port" if port.is_empty() && !v.is_empty() => {
                    port = v.to_owned();
                }
                _ => {}
            }
        }
    }
    if enabled && !host.is_empty() && !port.is_empty() {
        if let (Some(own_p), Ok(cfg_p)) = (exclude_own_port, port.parse::<u16>())
            && own_p == cfg_p
            && is_self_nas_host(&host)
        {
            return None;
        }
        let mut s = String::from("http");
        s.push_str("://");
        s.push_str(&host);
        s.push(':');
        s.push_str(&port);
        Some(s)
    } else {
        None
    }
}

pub fn read_dsm_system_proxy() -> Option<String> {
    read_dsm_external_proxy(None)
}

fn parse_proxy_snapshot(fallback_name: &str, v: &serde_json::Value) -> ProxySnapshot {
    let str_field = |k: &str| v.get(k).and_then(serde_json::Value::as_str).map(TriString::from);
    let bool_field = |k: &str| v.get(k).and_then(serde_json::Value::as_bool).unwrap_or(false);

    let history = v
        .get("history")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|h| DelayHistory {
                    time: h.get("time").and_then(serde_json::Value::as_str).unwrap_or("").into(),
                    delay: h
                        .get("delay")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|d| u16::try_from(d).ok())
                        .unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();

    let all = v.get("all").and_then(serde_json::Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(serde_json::Value::as_str)
            .map(TriString::from)
            .collect()
    });

    let dialer = str_field("dialer-proxy").filter(|s| !s.is_empty());

    ProxySnapshot {
        dialer_proxy: dialer,
        name: str_field("name").unwrap_or_else(|| fallback_name.into()),
        proxy_type: str_field("type").unwrap_or_else(|| "Unknown".into()),
        all,
        fixed: str_field("fixed"),
        hidden: v.get("hidden").and_then(serde_json::Value::as_bool),
        icon: str_field("icon"),
        now: str_field("now"),
        test_url: str_field("testUrl").or_else(|| str_field("test-url")),
        id: str_field("id"),
        history,
        capabilities: ProxyCapabilities {
            udp: bool_field("udp"),
            xudp: bool_field("xudp"),
            tfo: bool_field("tfo"),
            mptcp: bool_field("mptcp"),
            smux: bool_field("smux"),
        },
    }
}

fn parse_provider_snapshot(v: &serde_json::Value) -> Option<ProviderSnapshot> {
    let vehicle_type = match v.get("vehicleType").and_then(serde_json::Value::as_str).unwrap_or("") {
        "HTTP" | "http" => ProxyProviderVehicleType::Http,
        "File" | "file" => ProxyProviderVehicleType::File,
        "Inline" | "inline" => ProxyProviderVehicleType::Inline,
        _ => return None,
    };

    let proxies = v
        .get("proxies")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|p| {
                    let name = p.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
                    parse_proxy_snapshot(name, p)
                })
                .collect()
        })
        .unwrap_or_default();

    let updated_at = v
        .get("updatedAt")
        .and_then(serde_json::Value::as_str)
        .map(TriString::from);

    let subscription_info = v.get("subscriptionInfo").and_then(|info| {
        let obj = info.as_object()?;
        let num = |k: &str| {
            obj.get(k)
                .and_then(|val| val.as_i64().or_else(|| val.as_u64().map(|u| u as i64)))
                .unwrap_or(0)
        };
        Some(ProxySubscriptionInfo {
            upload: num("Upload"),
            download: num("Download"),
            total: num("Total"),
            expire: num("Expire"),
        })
    });

    Some(ProviderSnapshot {
        vehicle_type,
        proxies,
        updated_at,
        subscription_info,
    })
}

pub const CHAIN_PREFIX: &str = "🔗\u{2009}";

fn build_dialer_chain(chain: &ProxyChain, originals: &HashMap<&str, &YamlValue>) -> Option<Vec<YamlValue>> {
    let (entry, hops) = chain.nodes.split_first()?;
    originals.get(entry.as_str())?;
    let mut previous = entry.to_string();
    let mut copies = Vec::new();
    for (index, hop) in hops.iter().enumerate() {
        let mut copy = originals.get(hop.as_str())?.as_mapping()?.clone();
        let name = if index + 1 == hops.len() {
            chain.name.to_string()
        } else {
            format!("{} · {}", chain.name, index + 1)
        };
        copy.insert("name".into(), name.clone().into());
        copy.insert("dialer-proxy".into(), previous.into());
        copies.push(YamlValue::Mapping(copy));
        previous = name;
    }
    Some(copies)
}

pub fn apply_proxy_chains(config: &mut Mapping, profile: &PrfItem) {
    if profile.proxy_chains.is_empty() {
        return;
    }
    let selected: HashMap<_, _> = profile.selected_chains().collect();
    if selected.is_empty() {
        return;
    }
    let proxies = config
        .get("proxies")
        .and_then(YamlValue::as_sequence)
        .map_or(&[][..], Vec::as_slice);
    let originals: HashMap<_, _> = proxies
        .iter()
        .filter_map(|p| Some((p.get("name")?.as_str()?, p)))
        .collect();
    let mut groups = config
        .get("proxy-groups")
        .and_then(YamlValue::as_sequence)
        .cloned()
        .unwrap_or_default();

    let mut generated = Vec::new();
    for group in groups.iter_mut().filter_map(YamlValue::as_mapping_mut) {
        let Some(name) = group.get("name").and_then(YamlValue::as_str) else {
            continue;
        };
        let Some(chain) = selected.get(name) else {
            continue;
        };
        if group.get("type").and_then(YamlValue::as_str) != Some("select") {
            group.insert("type".into(), "select".into());
        }
        if let Some(copies) = build_dialer_chain(chain, &originals) {
            generated.extend(copies);
        } else {
            let mut unavailable = Mapping::new();
            unavailable.insert("name".into(), chain.name.as_str().into());
            unavailable.insert("type".into(), "reject".into());
            generated.push(YamlValue::Mapping(unavailable));
        }
        let members = group
            .entry("proxies".into())
            .or_insert_with(|| YamlValue::Sequence(Vec::new()));
        if let Some(seq) = members.as_sequence_mut() {
            seq.insert(0, chain.name.as_str().into());
        }
    }

    if !generated.is_empty() {
        config.insert("proxy-groups".into(), YamlValue::Sequence(groups));
        let all_proxies = config
            .entry("proxies".into())
            .or_insert_with(|| YamlValue::Sequence(Vec::new()));
        if let Some(seq) = all_proxies.as_sequence_mut() {
            seq.extend(generated);
        }
    }
}
