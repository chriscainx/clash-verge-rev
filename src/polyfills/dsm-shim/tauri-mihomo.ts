import { dsmFetch } from './transport'

// --- Wire types matching tauri-plugin-mihomo-api ---
export type LogLevel = 'DEBUG' | 'INFO' | 'WARNING' | 'ERROR' | 'SILENT'

export interface Traffic {
  up: number
  down: number
  upTotal?: number
  downTotal?: number
}

export interface Memory {
  inuse: number
  oslimit?: number
}

export interface Log {
  type: 'debug' | 'info' | 'warning' | 'error'
  payload: string
}

export interface Rule {
  type: string
  payload: string
  proxy: string
  size?: number
}

export interface RuleProvider {
  behavior: string
  format?: string
  name: string
  ruleCount: number
  type: string
  updatedAt: string
  vehicleType: string
}

export interface ProxyDelay {
  delay: number
}

export interface MihomoVersion {
  meta?: boolean
  premium?: boolean
  version: string
}

export interface BaseConfig {
  port: number
  'socks-port': number
  'redir-port': number
  'tproxy-port': number
  'mixed-port': number
  'allow-lan': boolean
  'bind-address': string
  mode: string
  'log-level': string
  ipv6: boolean
  tun?: {
    enable?: boolean
    device?: string
    stack?: string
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
  destinationIP: string
  sourceGeoIP?: string[]
  destinationGeoIP?: string[]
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
  process: string
  processPath: string
  specialProxy?: string
  specialRules?: string
  remoteDestination: string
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
  rule: string
  rulePayload: string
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

export async function getVersion(): Promise<MihomoVersion> {
  return mihomoRequest<MihomoVersion>('/version')
}

export async function getBaseConfig(): Promise<BaseConfig> {
  return mihomoRequest<BaseConfig>('/configs')
}

export async function patchBaseConfig(
  payload: Record<string, unknown>,
): Promise<void> {
  await mihomoRequest('/configs', 'PATCH', payload)
}

export async function getRules(): Promise<{ rules: Rule[] }> {
  return mihomoRequest<{ rules: Rule[] }>('/rules')
}

export async function getRuleProviders(): Promise<{
  providers: Record<string, RuleProvider>
}> {
  return mihomoRequest<{ providers: Record<string, RuleProvider> }>(
    '/providers/rules',
  )
}

export async function updateRuleProvider(providerName: string): Promise<void> {
  await mihomoRequest(
    `/providers/rules/${encodeURIComponent(providerName)}`,
    'PUT',
  )
}

export async function updateProxyProvider(providerName: string): Promise<void> {
  await mihomoRequest(
    `/providers/proxies/${encodeURIComponent(providerName)}`,
    'PUT',
  )
}

export async function updateGeo(): Promise<void> {
  await mihomoRequest('/configs/geo', 'POST')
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

// --- Multiplexed 1s Snapshot Poller emulating MihomoWebSocket over DSM CGI ---
type StreamKind =
  | 'traffic'
  | 'memory'
  | 'connections'
  | 'connections_count'
  | 'logs'

interface RuntimeSnapshotResponse {
  traffic?: Traffic
  memory?: Memory
  connections?: ConnectionFrame
  connectionsCount?: number
  logSeq?: number
  logs?: Log[]
}

const activeSockets = new Set<MihomoWebSocket<any>>()
let snapshotTimer: ReturnType<typeof setTimeout> | null = null
let snapshotInFlight = false
let lastLogSeq = 0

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

export class MihomoWebSocket<T = any> {
  readonly kind: StreamKind
  readonly logLevel?: LogLevel
  private listeners = new Set<(data: T) => void>()
  private errorListeners = new Set<(err: string) => void>()
  private closed = false

  private constructor(kind: StreamKind, logLevel?: LogLevel) {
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

  addListener(cb: (data: T) => void): () => void {
    this.listeners.add(cb)
    return () => {
      this.listeners.delete(cb)
    }
  }

  addErrorListener(cb: (err: string) => void): () => void {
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
        if (snap.memory) this._emit(snap.memory as unknown as T)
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
