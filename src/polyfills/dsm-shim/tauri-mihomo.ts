import { dsmFetch } from './transport'

// --- Wire types matching tauri-plugin-mihomo-api ---
export type LogLevel = 'DEBUG' | 'INFO' | 'WARNING' | 'ERROR' | 'SILENT'
export type ClashMode = 'rule' | 'global' | 'direct'
export type CoreUpdaterChannel = 'release' | 'alpha' | 'auto'
export type FindProcessMode = 'Strict' | 'Always' | 'Off'
export type MihomoGroupDelay = Record<string, number>

export type UnknownTagged = { Unknown: string }
export type RuleType = string | UnknownTagged
export type RuleBehavior = 'Domain' | 'IpCidr' | 'Classical' | UnknownTagged
export type RuleFormat = 'Yaml' | 'Text' | 'Mrs' | UnknownTagged
export type VehicleType =
  | 'File'
  | 'HTTP'
  | 'Compatible'
  | 'Inline'
  | UnknownTagged
export type ProviderType = 'Proxy' | 'Rule' | UnknownTagged

export interface Traffic {
  up: number
  down: number
  upTotal: number
  downTotal: number
}

export interface Memory {
  inuse: number
  oslimit: number
}

export interface Log {
  type: string
  payload: string
}

export interface Rule {
  type: RuleType
  index?: number
  payload: string
  proxy: string
  size: number
}

export interface Rules {
  rules: Rule[]
}

export interface RuleProvider {
  behavior: RuleBehavior
  format: RuleFormat
  name: string
  ruleCount: number
  type: ProviderType
  updatedAt: string
  vehicleType: VehicleType
}

export interface RuleProviders {
  providers: Record<string, RuleProvider>
}

export interface ProxyDelay {
  delay: number
}

export interface MihomoVersion {
  meta: boolean
  premium?: boolean
  version: string
}

export interface BaseConfig {
  port: number
  socksPort: number
  redirPort: number
  tproxyPort: number
  mixedPort: number
  allowLan: boolean
  bindAddress: string
  mode: ClashMode
  logLevel: LogLevel
  ipv6: boolean
  authentication: string[] | null
  'socks-port': number
  'redir-port': number
  'tproxy-port': number
  'mixed-port': number
  'allow-lan': boolean
  'bind-address': string
  'log-level': string
  tun?: {
    enable?: boolean
    device?: string
    stack?: string | UnknownTagged
    dnsHijack?: string[]
    autoRoute?: boolean
    autoDetectInterface?: boolean
    'dns-hijack'?: string[]
    'auto-route'?: boolean
    'auto-detect-interface'?: boolean
  }
  [key: string]: any
}

export interface ConnectionMetadata {
  network: string
  type: string
  sourceIP: string
  destinationIP?: string
  sourceGeoIP?: string[] | null
  destinationGeoIP?: string[] | null
  sourceIPASN?: string
  destinationIPASN?: string
  sourcePort: string
  destinationPort: string
  inboundIP?: string
  inboundPort?: string
  inboundName?: string
  inboundUser?: string
  host: string
  dnsMode?: string
  uid?: number
  process?: string
  processPath?: string
  specialProxy?: string
  specialRules?: string
  remoteDestination?: string
  dscp?: number
  sniffHost?: string
}

export interface ConnectionItem {
  id: string
  metadata: ConnectionMetadata
  upload: number
  download: number
  start: string
  chains: string[]
  providerChains?: string[] | null
  rule: string
  rulePayload: string
}

export interface Connections {
  downloadTotal: number
  uploadTotal: number
  connections: ConnectionItem[] | null
  memory: number
}

export interface ConnectionFrame {
  downloadTotal: number
  uploadTotal: number
  connections: ConnectionItem[] | null
  memory?: number
}

export interface ConnectionCountFrame {
  count: number
}

async function mihomoRequest<T = any>(
  path: string,
  method = 'GET',
  body?: unknown,
): Promise<T> {
  const res = await dsmFetch(`/mihomo${path.startsWith('/') ? path : `/${path}`}`, {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) {
    const errText = await res.text().catch(() => '')
    throw new Error(
      `Mihomo API ${method} ${path} failed (${res.status}): ${errText}`,
    )
  }
  if (res.status === 204) return undefined as T
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

function normalizeBaseConfig(raw: Record<string, any> | null | undefined): BaseConfig {
  const src = raw ?? {}
  const port = Number(src.port ?? 0)
  const socksPort = Number(src.socksPort ?? src['socks-port'] ?? 0)
  const redirPort = Number(src.redirPort ?? src['redir-port'] ?? 0)
  const tproxyPort = Number(src.tproxyPort ?? src['tproxy-port'] ?? 0)
  const mixedPort = Number(src.mixedPort ?? src['mixed-port'] ?? 7897)
  const allowLan = Boolean(src.allowLan ?? src['allow-lan'] ?? true)
  const bindAddress = String(src.bindAddress ?? src['bind-address'] ?? '*')
  const rawMode = String(src.mode ?? 'rule').toLowerCase()
  const mode: ClashMode =
    rawMode === 'global' || rawMode === 'direct' ? rawMode : 'rule'
  const rawLog = String(src.logLevel ?? src['log-level'] ?? 'info').toUpperCase()
  const logLevel: LogLevel =
    rawLog === 'DEBUG' ||
    rawLog === 'INFO' ||
    rawLog === 'WARNING' ||
    rawLog === 'ERROR' ||
    rawLog === 'SILENT'
      ? rawLog
      : rawLog === 'WARN'
        ? 'WARNING'
        : 'INFO'
  const ipv6 = Boolean(src.ipv6 ?? false)
  const authentication = Array.isArray(src.authentication)
    ? (src.authentication as string[])
    : null

  return {
    ...src,
    port,
    socksPort,
    redirPort,
    tproxyPort,
    mixedPort,
    allowLan,
    bindAddress,
    mode,
    logLevel,
    ipv6,
    authentication,
    'socks-port': socksPort,
    'redir-port': redirPort,
    'tproxy-port': tproxyPort,
    'mixed-port': mixedPort,
    'allow-lan': allowLan,
    'bind-address': bindAddress,
    'log-level': logLevel.toLowerCase(),
  }
}

const CAMEL_TO_KEBAB_CONFIG_KEYS: Record<string, string> = {
  socksPort: 'socks-port',
  redirPort: 'redir-port',
  tproxyPort: 'tproxy-port',
  mixedPort: 'mixed-port',
  allowLan: 'allow-lan',
  bindAddress: 'bind-address',
  logLevel: 'log-level',
  interfaceName: 'interface-name',
  routingMark: 'routing-mark',
  unifiedDelay: 'unified-delay',
  geodataMode: 'geodata-mode',
  geodataLoader: 'geodata-loader',
  geositeMatcher: 'geosite-matcher',
  tcpConcurrent: 'tcp-concurrent',
  findProcessMode: 'find-process-mode',
  globalUa: 'global-ua',
  etagSupport: 'etag-support',
  keepAliveInterval: 'keep-alive-interval',
  keepAliveIdle: 'keep-alive-idle',
  disableKeepAlive: 'disable-keep-alive',
}

export async function updateController(_controller: string): Promise<void> {}
export async function updateSecret(_secret: string): Promise<void> {}

export async function getVersion(): Promise<MihomoVersion> {
  const v = await mihomoRequest<Record<string, any>>('/version')
  return {
    meta: Boolean(v?.meta ?? true),
    premium: Boolean(v?.premium ?? false),
    version: String(v?.version ?? ''),
  }
}

export async function flushFakeIp(): Promise<void> {
  await mihomoRequest('/cache/fakeip/flush', 'POST')
}

export async function flushDNS(): Promise<void> {
  await mihomoRequest('/cache/dns/flush', 'POST')
}

export async function getBaseConfig(): Promise<BaseConfig> {
  const raw = await mihomoRequest<Record<string, any>>('/configs')
  return normalizeBaseConfig(raw)
}

export async function reloadConfig(
  force: boolean,
  configPath: string,
): Promise<void> {
  const qs = force ? '?force=true' : ''
  await mihomoRequest(`/configs${qs}`, 'PUT', { path: configPath })
}

export async function patchBaseConfig(
  payload: Record<string, unknown>,
): Promise<void> {
  const mapped: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(payload)) {
    const targetKey = CAMEL_TO_KEBAB_CONFIG_KEYS[k] ?? k
    mapped[targetKey] =
      targetKey === 'log-level' && typeof v === 'string' ? v.toLowerCase() : v
  }
  await mihomoRequest('/configs', 'PATCH', mapped)
}

export async function getRules(): Promise<Rules> {
  return mihomoRequest<Rules>('/rules')
}

export async function getRuleProviders(): Promise<RuleProviders> {
  return mihomoRequest<RuleProviders>('/providers/rules')
}

export async function updateRuleProvider(providerName: string): Promise<void> {
  await mihomoRequest(
    `/providers/rules/${encodeURIComponent(providerName)}`,
    'PUT',
  )
}

export async function getProxies(): Promise<{ proxies: Record<string, any> }> {
  return mihomoRequest('/proxies')
}

export async function getProxyByName(
  proxyName: string,
): Promise<Record<string, any> | null> {
  return mihomoRequest(`/proxies/${encodeURIComponent(proxyName)}`)
}

export async function getGroups(): Promise<{ proxies: any[] }> {
  const data = await getProxies()
  const list = Object.values(data?.proxies ?? {}).filter((p: any) =>
    Array.isArray(p?.all),
  )
  return { proxies: list }
}

export async function getGroupByName(
  groupName: string,
): Promise<Record<string, any>> {
  return mihomoRequest(`/proxies/${encodeURIComponent(groupName)}`)
}

export async function delayGroup(
  groupName: string,
  testUrl: string,
  timeout: number,
): Promise<MihomoGroupDelay> {
  const params = new URLSearchParams({
    url: testUrl,
    timeout: String(timeout),
  })
  return mihomoRequest<MihomoGroupDelay>(
    `/group/${encodeURIComponent(groupName)}/delay?${params.toString()}`,
  )
}

export async function getProxyProviders(): Promise<{
  providers: Record<string, any>
}> {
  return mihomoRequest('/providers/proxies')
}

export async function getProxyProviderByName(
  providerName: string,
): Promise<Record<string, any>> {
  return mihomoRequest(
    `/providers/proxies/${encodeURIComponent(providerName)}`,
  )
}

export async function updateProxyProvider(providerName: string): Promise<void> {
  await mihomoRequest(
    `/providers/proxies/${encodeURIComponent(providerName)}`,
    'PUT',
  )
}

export async function healthcheckProxyProvider(
  providerName: string,
): Promise<void> {
  await mihomoRequest(
    `/providers/proxies/${encodeURIComponent(providerName)}/healthcheck`,
    'GET',
  )
}

export async function updateGeo(): Promise<void> {
  await mihomoRequest('/configs/geo', 'POST')
}

export async function upgradeGeo(): Promise<void> {
  await updateGeo()
}

export async function restart(): Promise<void> {
  await mihomoRequest('/restart', 'POST')
}

export async function upgradeCore(
  _channel?: CoreUpdaterChannel,
  _force?: boolean,
): Promise<void> {}

export async function upgradeUi(): Promise<void> {}

export async function getConnections(): Promise<Connections> {
  return mihomoRequest<Connections>('/connections')
}

export async function closeAllConnections(): Promise<void> {
  await mihomoRequest('/connections', 'DELETE')
}

export async function closeConnection(id: string): Promise<void> {
  await mihomoRequest(`/connections/${encodeURIComponent(id)}`, 'DELETE')
}

export async function delayProxyByName(
  proxyName: string,
  testUrl: string,
  timeout: number,
): Promise<ProxyDelay> {
  const params = new URLSearchParams({
    url: testUrl,
    timeout: String(timeout),
  })
  return mihomoRequest<ProxyDelay>(
    `/proxies/${encodeURIComponent(proxyName)}/delay?${params.toString()}`,
  )
}

export async function healthcheckNodeInProvider(
  providerName: string,
  proxyName: string,
  testUrl: string,
  timeout: number,
): Promise<ProxyDelay> {
  const params = new URLSearchParams({
    url: testUrl,
    timeout: String(timeout),
  })
  return mihomoRequest<ProxyDelay>(
    `/providers/proxies/${encodeURIComponent(providerName)}/${encodeURIComponent(proxyName)}/healthcheck?${params.toString()}`,
  )
}

export async function selectNodeForGroup(
  groupName: string,
  proxyName: string,
): Promise<void> {
  await mihomoRequest(
    `/proxies/${encodeURIComponent(groupName)}`,
    'PUT',
    { name: proxyName },
  )
}

export async function unfixedProxy(groupName: string): Promise<void> {
  await mihomoRequest(`/proxies/${encodeURIComponent(groupName)}`, 'DELETE')
}

export async function clearAllWsConnections(): Promise<void> {
  await MihomoWebSocket.cleanupAll()
}

// --- Multiplexed 1s Snapshot Poller emulating MihomoWebSocket over DSM CGI ---
type StreamKind =
  | 'traffic'
  | 'memory'
  | 'connections'
  | 'connections_count'
  | 'logs'

interface RuntimeSnapshotResponse {
  traffic?: Traffic
  memory?: Partial<Memory>
  connections?: ConnectionFrame
  connectionsCount?: number
  logSeq?: number
  logs?: Log[]
}

const activeSockets = new Set<MihomoWebSocket<any>>()
let snapshotTimer: ReturnType<typeof setTimeout> | null = null
let snapshotInFlight = false
let lastLogSeq = 0
let nextSocketId = 1

async function tickRuntimeSnapshot() {
  if (activeSockets.size === 0) {
    snapshotTimer = null
    return
  }

  if (
    !snapshotInFlight &&
    (typeof document === 'undefined' || document.visibilityState !== 'hidden')
  ) {
    snapshotInFlight = true
    try {
      let needConns = false
      let needLogs = false
      for (const sock of activeSockets) {
        if (sock.kind === 'connections') needConns = true
        if (sock.kind === 'logs') needLogs = true
      }

      const qs = new URLSearchParams({
        conns: needConns ? '1' : '0',
        logs: needLogs ? '1' : '0',
        log_since: String(lastLogSeq),
      })
      const res = await dsmFetch(`/runtime-snapshot?${qs.toString()}`)
      if (res.ok) {
        const snap = (await res.json()) as RuntimeSnapshotResponse
        if (typeof snap.logSeq === 'number' && snap.logSeq > lastLogSeq) {
          lastLogSeq = snap.logSeq
        }
        for (const sock of [...activeSockets]) {
          sock._deliverSnapshot(snap)
        }
      }
    } catch (err) {
      for (const sock of [...activeSockets]) {
        sock._deliverError(`Websocket error: ${String(err)}`)
      }
    } finally {
      snapshotInFlight = false
    }
  }

  if (activeSockets.size > 0) {
    snapshotTimer = setTimeout(tickRuntimeSnapshot, 1000)
  } else {
    snapshotTimer = null
  }
}

function registerSocket(sock: MihomoWebSocket<any>) {
  activeSockets.add(sock)
  if (!snapshotTimer) {
    snapshotTimer = setTimeout(tickRuntimeSnapshot, 80)
  }
}

function unregisterSocket(sock: MihomoWebSocket<any>) {
  activeSockets.delete(sock)
  if (activeSockets.size === 0 && snapshotTimer) {
    clearTimeout(snapshotTimer)
    snapshotTimer = null
  }
}

export class MihomoWebSocket<T extends object = any> {
  readonly id: string
  readonly kind: StreamKind
  readonly logLevel?: LogLevel
  private listeners = new Set<(data: Readonly<T>) => void>()
  private errorListeners = new Set<(err: string) => void>()
  private closed = false

  private constructor(kind: StreamKind, logLevel?: LogLevel) {
    this.id = `dsm-ws-${nextSocketId++}`
    this.kind = kind
    this.logLevel = logLevel
    registerSocket(this)
  }

  static async connect_traffic(): Promise<MihomoWebSocket<Traffic>> {
    return new MihomoWebSocket<Traffic>('traffic')
  }

  static async connect_memory(): Promise<MihomoWebSocket<Memory>> {
    return new MihomoWebSocket<Memory>('memory')
  }

  static async connect_connections(): Promise<
    MihomoWebSocket<ConnectionFrame>
  > {
    return new MihomoWebSocket<ConnectionFrame>('connections')
  }

  static async connect_connections_count(): Promise<
    MihomoWebSocket<ConnectionCountFrame>
  > {
    return new MihomoWebSocket<ConnectionCountFrame>('connections_count')
  }

  static async connect_logs(
    level?: LogLevel,
  ): Promise<MihomoWebSocket<Log>> {
    return new MihomoWebSocket<Log>('logs', level)
  }

  static async cleanupAll(): Promise<void> {
    for (const sock of [...activeSockets]) {
      await sock.close()
    }
  }

  static async get_all_instances(): Promise<MihomoWebSocket<object>[]> {
    return [...activeSockets]
  }

  addListener = (cb: (data: Readonly<T>) => void): (() => void) => {
    this.listeners.add(cb)
    return () => {
      this.listeners.delete(cb)
    }
  }

  addErrorListener = (cb: (err: string) => void): (() => void) => {
    this.errorListeners.add(cb)
    return () => {
      this.errorListeners.delete(cb)
    }
  }

  async close(): Promise<void> {
    if (this.closed) return
    this.closed = true
    this.listeners.clear()
    this.errorListeners.clear()
    unregisterSocket(this)
  }

  _deliverSnapshot(snap: RuntimeSnapshotResponse) {
    if (this.closed || this.listeners.size === 0) return
    switch (this.kind) {
      case 'traffic':
        if (snap.traffic) this._emit(snap.traffic as unknown as T)
        break
      case 'memory':
        if (snap.memory) {
          this._emit({
            inuse: snap.memory.inuse ?? 0,
            oslimit: snap.memory.oslimit ?? 0,
          } as unknown as T)
        }
        break
      case 'connections':
        if (snap.connections) this._emit(snap.connections as unknown as T)
        break
      case 'connections_count':
        if (typeof snap.connectionsCount === 'number') {
          this._emit({ count: snap.connectionsCount } as unknown as T)
        }
        break
      case 'logs':
        if (Array.isArray(snap.logs)) {
          for (const item of snap.logs) {
            this._emit(item as unknown as T)
          }
        }
        break
    }
  }

  _deliverError(message: string) {
    if (this.closed) return
    for (const cb of [...this.errorListeners]) {
      try {
        cb(message)
      } catch {}
    }
  }

  private _emit(payload: T) {
    for (const cb of [...this.listeners]) {
      try {
        cb(payload)
      } catch (err) {
        console.warn('[dsm-shim] MihomoWebSocket listener error:', err)
      }
    }
  }
}
