// Shared HTTP transport & Synology DSM SynoToken helper for DSM Web mode.
// Routes all CGI calls to exact `./api.cgi?_p=<route>&SynoToken=<tok>` so DSM 7.2+'s
// default `/webman/3rdparty/<pkg>/*.cgi` nginx rule always matches without requiring
// custom `PATH_INFO` mustache templates, and unwraps `X-Verge-Status` so DSM nginx
// never replaces 4xx/5xx JSON payloads with Synology's HTML error page.

let cachedSynoToken: string | null = null
let synoTokenResolved = false
let synoTokenFetchPromise: Promise<string | null> | null = null

export type DispatchedEvent = {
  seq?: number
  event: string
  payload: unknown
}

type EventBridgeHook = (events: DispatchedEvent[]) => void
let eventBridgeHook: EventBridgeHook | null = null

export function registerEventBridgeHook(hook: EventBridgeHook) {
  eventBridgeHook = hook
}

export function notifyPiggybackedEvents(events?: DispatchedEvent[] | null) {
  if (events && events.length > 0 && eventBridgeHook) {
    eventBridgeHook(events)
  }
}

export function getDsmBasePrefix(): string {
  if (typeof window !== 'undefined') {
    const match = window.location.pathname.match(/^(.*?)webman\/3rdparty\//)
    if (match?.[1]) {
      return match[1]
    }
  }
  return '/'
}

export function getApiBase(): string {
  if (typeof window !== 'undefined') {
    const custom = (window as unknown as { __VERGE_DSM_API_BASE__?: string })
      .__VERGE_DSM_API_BASE__
    if (custom) return custom.replace(/\/+$/, '')
  }
  return './api.cgi'
}

export function getCachedSynoToken(): string | null {
  return cachedSynoToken
}

function readDesktopFrameSynoToken(): string | null {
  if (typeof window === 'undefined') return null
  try {
    const urlToken = new URLSearchParams(window.location.search).get('SynoToken')
    if (urlToken) return urlToken
  } catch {
    // Ignore malformed search params
  }

  const candidates: unknown[] = []
  try {
    if (window.parent && window.parent !== window) candidates.push(window.parent)
  } catch {}
  try {
    if (window.top && window.top !== window) candidates.push(window.top)
  } catch {}
  try {
    if (window.opener?.top) candidates.push(window.opener.top)
  } catch {}

  for (const cand of candidates) {
    try {
      const win = cand as {
        SYNO?: { SDS?: { Session?: { SynoToken?: string } } }
      }
      const tok = win?.SYNO?.SDS?.Session?.SynoToken
      if (tok) return String(tok)
    } catch {
      // Cross-origin frame access blocked
    }
  }
  return null
}

async function fetchSynoTokenFromLoginCgi(): Promise<string | null> {
  if (typeof window === 'undefined') return null
  if (!window.location.pathname.includes('/webman/')) return null

  const controller = new AbortController()
  const timer = window.setTimeout(() => controller.abort(), 2500)
  try {
    const res = await window.fetch(`${getDsmBasePrefix()}webman/login.cgi`, {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      signal: controller.signal,
    })
    if (!res.ok) return null
    const text = await res.text()
    try {
      const json = JSON.parse(text) as { SynoToken?: string; success?: boolean }
      if (json?.SynoToken) {
        cachedSynoToken = json.SynoToken
        synoTokenResolved = true
        return cachedSynoToken
      }
      if (json?.success === true) {
        cachedSynoToken = null
        synoTokenResolved = true
        return null
      }
    } catch {
      const match = text.match(/"SynoToken"\s*:\s*"([^"]+)"/)
      if (match?.[1]) {
        cachedSynoToken = match[1]
        synoTokenResolved = true
        return cachedSynoToken
      }
    }
    return null
  } catch {
    return null
  } finally {
    window.clearTimeout(timer)
  }
}

export async function ensureSynoToken(forceRefresh = false): Promise<string | null> {
  if (!forceRefresh) {
    if (cachedSynoToken) return cachedSynoToken
    if (synoTokenResolved) return cachedSynoToken
    const frameTok = readDesktopFrameSynoToken()
    if (frameTok) {
      cachedSynoToken = frameTok
      synoTokenResolved = true
      return cachedSynoToken
    }
  } else {
    cachedSynoToken = null
    synoTokenResolved = false
  }

  if (!synoTokenFetchPromise) {
    synoTokenFetchPromise = fetchSynoTokenFromLoginCgi().finally(() => {
      synoTokenFetchPromise = null
    })
  }
  const fetched = await synoTokenFetchPromise
  if (fetched) return fetched

  if (forceRefresh) {
    const fallbackFrameTok = readDesktopFrameSynoToken()
    if (fallbackFrameTok) {
      cachedSynoToken = fallbackFrameTok
      synoTokenResolved = true
      return cachedSynoToken
    }
  }
  return cachedSynoToken
}

export function buildDsmApiUrl(subPath: string, token?: string | null): string {
  const base = getApiBase()
  const raw = subPath.startsWith('/') ? subPath : `/${subPath}`

  // Support non-CGI direct HTTP dev endpoints (e.g. http://127.0.0.1:19099)
  if (!base.endsWith('.cgi')) {
    return `${base}${raw}`
  }

  const qIdx = raw.indexOf('?')
  const routePart = qIdx >= 0 ? raw.slice(0, qIdx) : raw
  const existingQuery = qIdx >= 0 ? raw.slice(qIdx + 1) : ''

  const params = new URLSearchParams()
  params.set('_p', routePart)
  if (existingQuery) {
    const extra = new URLSearchParams(existingQuery)
    extra.forEach((v, k) => {
      if (k !== '_p' && k !== 'SynoToken') {
        params.append(k, v)
      }
    })
  }
  if (token) {
    params.set('SynoToken', token)
  }
  return `${base}?${params.toString()}`
}

async function unwrapCgiResponse(res: Response): Promise<Response> {
  const realStatusHeader = res.headers.get('X-Verge-Status')
  if (!realStatusHeader) return res
  const realStatus = Number(realStatusHeader)
  if (!Number.isFinite(realStatus) || realStatus < 100 || realStatus === res.status) {
    return res
  }
  const buf = await res.arrayBuffer()
  return new Response(buf, {
    status: realStatus,
    headers: res.headers,
  })
}

export interface DsmRequestInit extends RequestInit {
  timeoutMs?: number
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs?: number,
): Promise<Response> {
  if (!timeoutMs || timeoutMs <= 0 || init.signal) {
    return window.fetch(url, init)
  }
  const controller = new AbortController()
  const timer = window.setTimeout(() => controller.abort(), timeoutMs)
  try {
    return await window.fetch(url, {
      ...init,
      signal: controller.signal,
    })
  } finally {
    window.clearTimeout(timer)
  }
}

export async function dsmFetch(
  subPath: string,
  init: DsmRequestInit = {},
): Promise<Response> {
  const { timeoutMs = 20_000, ...reqInit } = init
  const token = await ensureSynoToken(false)
  const headers = new Headers(reqInit.headers ?? {})
  if (token && !headers.has('X-SYNO-TOKEN')) {
    headers.set('X-SYNO-TOKEN', token)
  }

  const firstUrl = buildDsmApiUrl(subPath, token)
  const rawRes = await fetchWithTimeout(
    firstUrl,
    {
      ...reqInit,
      headers,
      credentials: 'same-origin',
    },
    timeoutMs,
  )
  const res = await unwrapCgiResponse(rawRes)

  if (res.status === 401 || res.status === 403) {
    const freshToken = await ensureSynoToken(true)
    if (freshToken) {
      headers.set('X-SYNO-TOKEN', freshToken)
    } else {
      headers.delete('X-SYNO-TOKEN')
    }
    const retryUrl = buildDsmApiUrl(subPath, freshToken)
    const retryRaw = await fetchWithTimeout(
      retryUrl,
      {
        ...reqInit,
        headers,
        credentials: 'same-origin',
      },
      timeoutMs,
    )
    return unwrapCgiResponse(retryRaw)
  }

  return res
}

export async function writeClipboardFallback(text: string): Promise<void> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return
    } catch {
      // Fall back to execCommand for plain HTTP LAN DSM sessions
    }
  }
  if (typeof document !== 'undefined') {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.left = '-9999px'
    ta.style.top = '0'
    document.body.appendChild(ta)
    ta.focus()
    ta.select()
    try {
      document.execCommand('copy')
    } finally {
      document.body.removeChild(ta)
    }
  }
}
