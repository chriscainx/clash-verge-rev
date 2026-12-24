import {
  dsmFetch,
  registerEventBridgeHook,
  type DispatchedEvent,
} from './transport'

export type UnlistenFn = () => void

export interface Event<T = unknown> {
  event: string
  id: number
  payload: T
}

export type EventCallback<T = unknown> = (event: Event<T>) => void

const listeners = new Map<string, Set<{ id: number; handler: EventCallback<any> }>>()
let nextListenerId = 1
let lastEventSeq = 0
let pollTimer: ReturnType<typeof setTimeout> | null = null
let pollingActive = false

function dispatchLocalEvent(eventName: string, payload: unknown, seq?: number) {
  if (typeof seq === 'number' && seq > lastEventSeq) {
    lastEventSeq = seq
  }
  const bucket = listeners.get(eventName)
  if (!bucket || bucket.size === 0) return
  for (const entry of [...bucket]) {
    try {
      entry.handler({
        event: eventName,
        id: entry.id,
        payload,
      })
    } catch (err) {
      console.warn(`[dsm-shim] Error in event listener for ${eventName}:`, err)
    }
  }
}

registerEventBridgeHook((events: DispatchedEvent[]) => {
  for (const item of events) {
    dispatchLocalEvent(item.event, item.payload, item.seq)
  }
})

function totalListenerCount(): number {
  let total = 0
  for (const set of listeners.values()) total += set.size
  return total
}

async function pollBackendEvents() {
  if (!pollingActive || totalListenerCount() === 0) {
    pollTimer = null
    pollingActive = false
    return
  }

  try {
    if (typeof document === 'undefined' || document.visibilityState !== 'hidden') {
      const res = await dsmFetch(`/events?since=${lastEventSeq}`, {
        method: 'GET',
      })
      if (res.ok) {
        const body = (await res.json()) as {
          seq?: number
          events?: DispatchedEvent[]
        }
        if (Array.isArray(body.events)) {
          for (const ev of body.events) {
            dispatchLocalEvent(ev.event, ev.payload, ev.seq)
          }
        }
        if (typeof body.seq === 'number' && body.seq > lastEventSeq) {
          lastEventSeq = body.seq
        }
      }
    }
  } catch {
    // Transient network or restart; retry on next tick
  } finally {
    if (pollingActive && totalListenerCount() > 0) {
      pollTimer = setTimeout(pollBackendEvents, 2000)
    } else {
      pollingActive = false
      pollTimer = null
    }
  }
}

function ensurePollingStarted() {
  if (pollingActive) return
  pollingActive = true
  pollTimer = setTimeout(pollBackendEvents, 1000)
}

export async function listen<T = unknown>(
  event: string,
  handler: EventCallback<T>,
): Promise<UnlistenFn> {
  const id = nextListenerId++
  let bucket = listeners.get(event)
  if (!bucket) {
    bucket = new Set()
    listeners.set(event, bucket)
  }
  const record = { id, handler }
  bucket.add(record)
  ensurePollingStarted()

  return () => {
    const set = listeners.get(event)
    if (!set) return
    set.delete(record)
    if (set.size === 0) {
      listeners.delete(event)
    }
    if (totalListenerCount() === 0 && pollTimer) {
      clearTimeout(pollTimer)
      pollTimer = null
      pollingActive = false
    }
  }
}

export async function once<T = unknown>(
  event: string,
  handler: EventCallback<T>,
): Promise<UnlistenFn> {
  let unlisten: UnlistenFn | null = null
  unlisten = await listen<T>(event, (ev) => {
    unlisten?.()
    handler(ev)
  })
  return unlisten
}

export async function emit(event: string, payload?: unknown): Promise<void> {
  dispatchLocalEvent(event, payload ?? null)
}

export async function emitTo(
  _target: string,
  event: string,
  payload?: unknown,
): Promise<void> {
  dispatchLocalEvent(event, payload ?? null)
}
