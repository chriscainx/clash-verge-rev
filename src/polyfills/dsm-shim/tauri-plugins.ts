import { dsmFetch, writeClipboardFallback } from './transport'

// In-memory virtual file registry so browser-picked or dropped files seamlessly satisfy readTextFile()/exists()
const virtualFiles = new Map<string, File>()
let nextVirtualId = 1

export function registerVirtualFile(file: File): string {
  const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, '_')
  const vpath = `/virtual-upload/${nextVirtualId++}-${safeName}`
  virtualFiles.set(vpath, file)
  return vpath
}

// --- @tauri-apps/plugin-dialog ---
export interface DialogFilter {
  name: string
  extensions: string[]
}

export interface OpenDialogOptions {
  multiple?: boolean
  directory?: boolean
  filters?: DialogFilter[]
  defaultPath?: string
  title?: string
}

export interface SaveDialogOptions {
  filters?: DialogFilter[]
  defaultPath?: string
  title?: string
}

async function uploadServerStagingFile(
  endpoint: string,
  file: File,
): Promise<string> {
  const buf = await file.arrayBuffer()
  const res = await dsmFetch(
    `${endpoint}?filename=${encodeURIComponent(file.name)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: buf,
    },
  )
  if (!res.ok) {
    throw new Error(`Upload failed (HTTP ${res.status})`)
  }
  const json = (await res.json()) as { path?: string }
  if (!json.path) {
    throw new Error('Server did not return staged path')
  }
  return json.path
}

export async function open(
  options?: OpenDialogOptions,
): Promise<string | string[] | null> {
  if (typeof document === 'undefined' || options?.directory) {
    return null
  }

  const extensions =
    options?.filters?.flatMap((f) => f.extensions.map((ext) => `.${ext}`)) ?? []

  return new Promise((resolve) => {
    const input = document.createElement('input')
    input.type = 'file'
    input.style.display = 'none'
    if (options?.multiple) input.multiple = true
    if (extensions.length > 0) input.accept = extensions.join(',')

    let settled = false
    const finish = (val: string | string[] | null) => {
      if (settled) return
      settled = true
      if (input.parentNode) input.parentNode.removeChild(input)
      resolve(val)
    }

    input.addEventListener('cancel', () => finish(null))
    input.addEventListener('change', () => {
      void (async () => {
        const files = input.files ? Array.from(input.files) : []
        if (files.length === 0) {
          finish(null)
          return
        }
        try {
          const mapped: string[] = []
          for (const file of files) {
            const lower = file.name.toLowerCase()
            if (lower.endsWith('.zip')) {
              // Backup archive import requires a real staged path on the daemon filesystem
              mapped.push(await uploadServerStagingFile('/backup/upload', file))
            } else if (
              lower.endsWith('.png') ||
              lower.endsWith('.ico') ||
              lower.endsWith('.svg') ||
              lower.endsWith('.webp')
            ) {
              mapped.push(await uploadServerStagingFile('/icon/upload', file))
            } else {
              mapped.push(registerVirtualFile(file))
            }
          }
          finish(options?.multiple ? mapped : (mapped[0] ?? null))
        } catch (err) {
          console.error('[dsm-shim] Failed to stage selected file:', err)
          finish(null)
        }
      })()
    })

    document.body.appendChild(input)
    input.click()
  })
}

export async function save(
  options?: SaveDialogOptions,
): Promise<string | null> {
  const filename = options?.defaultPath || `clash-verge-backup-${Date.now()}.zip`
  return `/virtual-download/${filename}`
}

// --- @tauri-apps/plugin-fs ---
export async function readTextFile(filePath: string): Promise<string> {
  const local = virtualFiles.get(filePath)
  if (local) {
    return local.text()
  }
  const res = await dsmFetch(`/file/text?path=${encodeURIComponent(filePath)}`)
  if (!res.ok) {
    throw new Error(`readTextFile failed for ${filePath} (HTTP ${res.status})`)
  }
  return res.text()
}

export async function exists(filePath: string): Promise<boolean> {
  if (virtualFiles.has(filePath)) return true
  try {
    const res = await dsmFetch(
      `/file/exists?path=${encodeURIComponent(filePath)}`,
    )
    if (!res.ok) return false
    const data = (await res.json()) as { exists?: boolean }
    return Boolean(data.exists)
  } catch {
    return false
  }
}

// --- @tauri-apps/plugin-clipboard-manager ---
export async function writeText(text: string): Promise<void> {
  await writeClipboardFallback(text)
}

export async function readText(): Promise<string> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.readText) {
    try {
      return await navigator.clipboard.readText()
    } catch {
      // Fallback when browser blocks clipboard read on non-HTTPS LAN origin
    }
  }
  if (typeof window !== 'undefined') {
    return window.prompt('请粘贴剪贴板内容 (Paste subscription URL or text):') ?? ''
  }
  return ''
}

// --- @tauri-apps/plugin-opener ---
export async function openUrl(url: string): Promise<void> {
  if (typeof window !== 'undefined') {
    window.open(url, '_blank', 'noopener,noreferrer')
  }
}

export async function openPath(_path: string): Promise<void> {
  // No-op in remote DSM web mode
}

// --- @tauri-apps/plugin-http ---
export async function fetch(
  input: URL | Request | string,
  init?: RequestInit & { connectTimeout?: number; proxy?: unknown },
): Promise<Response> {
  const targetUrl =
    typeof input === 'string'
      ? input
      : input instanceof URL
        ? input.toString()
        : input.url

  // Proxy external HTTP checks (such as GeoIP exit-node checks) through the NAS daemon so CORS never blocks
  // and requests traverse the NAS's Mihomo :7897 proxy port.
  const headersObj: Record<string, string> = {}
  if (init?.headers) {
    new Headers(init.headers).forEach((v, k) => {
      headersObj[k] = v
    })
  }

  const res = await dsmFetch('/proxy-fetch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: targetUrl,
      method: init?.method ?? 'GET',
      headers: headersObj,
      timeoutMs: init?.connectTimeout ?? 10_000,
    }),
  })

  if (!res.ok) {
    throw new Error(`Proxy fetch failed (HTTP ${res.status})`)
  }
  const wrapped = (await res.json()) as {
    status: number
    headers?: Record<string, string>
    body: string
  }
  return new Response(wrapped.body, {
    status: wrapped.status || 200,
    headers: wrapped.headers ?? { 'Content-Type': 'application/json' },
  })
}

// --- @tauri-apps/plugin-updater ---
export interface CheckOptions {
  headers?: HeadersInit
  timeout?: number
  proxy?: string
  target?: string
  allowDowngrades?: boolean
}

export interface Update {
  available: boolean
  currentVersion: string
  version: string
  date?: string
  body?: string
  rawJson: Record<string, unknown>
  downloadAndInstall: (cb?: (ev: unknown) => void) => Promise<void>
  close: () => Promise<void>
}

export async function check(_options?: CheckOptions): Promise<Update | null> {
  return null
}
