import {
  buildDsmApiUrl,
  dsmFetch,
  getCachedSynoToken,
  notifyPiggybackedEvents,
  type DispatchedEvent,
  writeClipboardFallback,
} from './transport'

export class Channel<T = unknown> {
  readonly id: number
  onmessage: ((response: T) => void) | null = null
  private static nextId = 1

  constructor(onmessage?: (response: T) => void) {
    this.id = Channel.nextId++
    if (onmessage) {
      this.onmessage = onmessage
    }
  }

  toJSON(): string {
    return `__CHANNEL__:${this.id}`
  }
}

interface InvokeEnvelope<T> {
  ok: boolean
  data?: T
  error?: unknown
  events?: DispatchedEvent[]
  channelMessages?: Array<{ id: number; payload: unknown }>
}

function collectChannels(
  args: Record<string, unknown> | undefined,
): Map<number, Channel<any>> {
  const map = new Map<number, Channel<any>>()
  if (!args) return map
  for (const val of Object.values(args)) {
    if (val instanceof Channel) {
      map.set(val.id, val)
    }
  }
  return map
}

export async function invoke<T = unknown>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T> {
  if (cmd === 'export_local_backup' && args && typeof args.filename === 'string') {
    const filename = args.filename
    const res = await dsmFetch(
      `/backup/export?filename=${encodeURIComponent(filename)}`,
      { method: 'GET', timeoutMs: 60_000 },
    )
    if (!res.ok) {
      throw new Error(`Failed to export backup (${res.status})`)
    }
    const blob = await res.blob()
    const blobUrl = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = blobUrl
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    setTimeout(() => URL.revokeObjectURL(blobUrl), 10_000)
    return null as T
  }

  const channels = collectChannels(args)
  // Longer timeout for subscription downloads, WebDAV sync, and media unlock probes
  const isLongTask =
    cmd.includes('profile') ||
    cmd.includes('backup') ||
    cmd.includes('webdav') ||
    cmd.includes('unlock') ||
    cmd.includes('geo')
  const res = await dsmFetch(`/invoke/${encodeURIComponent(cmd)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(args ?? {}),
    timeoutMs: isLongTask ? 60_000 : 15_000,
  })

  const text = await res.text()
  let parsed: InvokeEnvelope<T> | null
  try {
    parsed = text ? (JSON.parse(text) as InvokeEnvelope<T>) : null
  } catch {
    throw new Error(
      `Invalid response from DSM backend for ${cmd} (HTTP ${res.status}): ${text.slice(0, 200)}`,
    )
  }

  if (parsed?.channelMessages && channels.size > 0) {
    for (const msg of parsed.channelMessages) {
      const ch = channels.get(msg.id)
      if (ch?.onmessage) {
        try {
          ch.onmessage(msg.payload)
        } catch (err) {
          console.warn('[dsm-shim] Channel callback error:', err)
        }
      }
    }
  }

  if (parsed?.events) {
    notifyPiggybackedEvents(parsed.events)
  }

  if (!res.ok || !parsed || !parsed.ok) {
    throw parsed?.error ?? { detail: `Command ${cmd} failed (HTTP ${res.status})` }
  }

  if (cmd === 'copy_clash_env') {
    const envText =
      typeof parsed.data === 'string' && parsed.data
        ? parsed.data
        : buildDefaultClashEnvSnippet()
    await writeClipboardFallback(envText)
    return null as T
  }

  return (parsed.data ?? null) as T
}

function buildDefaultClashEnvSnippet(): string {
  const host =
    typeof window !== 'undefined' && window.location.hostname
      ? window.location.hostname
      : '127.0.0.1'
  return `export https_proxy=http://${host}:7897 http_proxy=http://${host}:7897 all_proxy=socks5://${host}:7897`
}

export function convertFileSrc(filePath: string, _protocol = 'asset'): string {
  if (!filePath) return ''
  if (
    filePath.startsWith('http://') ||
    filePath.startsWith('https://') ||
    filePath.startsWith('data:') ||
    filePath.startsWith('blob:')
  ) {
    return filePath
  }
  return buildDsmApiUrl(
    `/file?path=${encodeURIComponent(filePath)}`,
    getCachedSynoToken(),
  )
}
