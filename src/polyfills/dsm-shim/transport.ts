// Shared HTTP transport & Synology DSM SynoToken helper for DSM Web mode.

let cachedSynoToken: string | null = null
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

export function getApiBase(): string {
  if (typeof window !== 'undefined') {
    const custom = (window as unknown as { __VERGE_DSM_API_BASE__?: string })
      .__VERGE_DSM_API_BASE__
    if (custom) return custom.replace(/\/+$/, '')
    // When running inside DSM /webman/3rdparty/clash-verge/index.html, ./api.cgi resolves sibling CGI.
    if (window.location.pathname.includes('/webman/3rdparty/')) {
      return './api.cgi'
    }
  }
  return './api.cgi'
}

export async function ensureSynoToken(): Promise<string | null> {
  if (cachedSynoToken) return cachedSynoToken
  if (typeof window === 'undefined') return null

  // Check URL query or global DSM parent frame token first
  try {
    const urlToken = new URLSearchParams(window.location.search).get('SynoToken')
    if (urlToken) {
      cachedSynoToken = urlToken
      return cachedSynoToken
    }
    const parentWin = window.parent as unknown as {
      SYNO?: { SDS?: { Session?: { SynoToken?: string } } }
    }
    const sdsToken = parentWin?.SYNO?.SDS?.Session?.SynoToken
    if (sdsToken) {
      cachedSynoToken = sdsToken
      return cachedSynoToken
    }
  } catch {
    // Cross-frame access blocked or non-DSM environment
  }

  if (!window.location.pathname.includes('/webman/')) {
    return null
  }

  if (!synoTokenFetchPromise) {
    synoTokenFetchPromise = window
      .fetch('/webman/login.cgi', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      })
      .then(async (res) => {
        if (!res.ok) return null
        const text = await res.text()
        try {
          const json = JSON.parse(text) as { SynoToken?: string }
          if (json?.SynoToken) {
            cachedSynoToken = json.SynoToken
            return cachedSynoToken
          }
        } catch {
          const match = text.match(/"SynoToken"\s*:\s*"([^"]+)"/)
          if (match?.[1]) {
            cachedSynoToken = match[1]
            return cachedSynoToken
          }
        }
        return null
      })
      .catch(() => null)
      .finally(() => {
        synoTokenFetchPromise = null
      })
  }
  return synoTokenFetchPromise
}

export async function dsmFetch(
  subPath: string,
  init: RequestInit = {},
): Promise<Response> {
  const base = getApiBase()
  const normalizedPath = subPath.startsWith('/') ? subPath : `/${subPath}`
  const token = await ensureSynoToken()
  const headers = new Headers(init.headers ?? {})
  if (token && !headers.has('X-SYNO-TOKEN')) {
    headers.set('X-SYNO-TOKEN', token)
  }
  const url = `${base}${normalizedPath}`
  const res = await window.fetch(url, {
    ...init,
    headers,
    credentials: 'same-origin',
  })
  if (res.status === 401 || res.status === 403) {
    // Clear stale SynoToken once and retry
    if (cachedSynoToken) {
      cachedSynoToken = null
      const freshToken = await ensureSynoToken()
      if (freshToken) {
        headers.set('X-SYNO-TOKEN', freshToken)
        return window.fetch(url, {
          ...init,
          headers,
          credentials: 'same-origin',
        })
      }
    }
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
