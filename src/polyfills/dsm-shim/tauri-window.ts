import { listen, type EventCallback, type UnlistenFn } from './tauri-event'
import { registerVirtualFile } from './tauri-plugins'

export type Theme = 'light' | 'dark'

export interface DragDropPayload {
  type: 'enter' | 'over' | 'drop' | 'leave'
  paths: string[]
  position: { x: number; y: number }
}

export class Window {
  readonly label: string

  constructor(label = 'main') {
    this.label = label
  }

  async isMaximized(): Promise<boolean> {
    if (typeof document !== 'undefined' && document.fullscreenElement) {
      return true
    }
    return false
  }

  async maximize(): Promise<void> {
    if (
      typeof document !== 'undefined' &&
      document.documentElement.requestFullscreen
    ) {
      await document.documentElement.requestFullscreen().catch(() => {})
    }
  }

  async unmaximize(): Promise<void> {
    if (
      typeof document !== 'undefined' &&
      document.fullscreenElement &&
      document.exitFullscreen
    ) {
      await document.exitFullscreen().catch(() => {})
    }
  }

  async toggleMaximize(): Promise<void> {
    if (await this.isMaximized()) {
      await this.unmaximize()
    } else {
      await this.maximize()
    }
  }

  async minimize(): Promise<void> {
    // Handled natively by Synology DSM AppWindow titlebar
  }

  async close(): Promise<void> {
    // Handled natively by Synology DSM AppWindow titlebar
  }

  async show(): Promise<void> {}
  async hide(): Promise<void> {}
  async setFocus(): Promise<void> {
    if (typeof window !== 'undefined') window.focus()
  }

  async startDragging(): Promise<void> {}

  async isVisible(): Promise<boolean> {
    if (typeof document === 'undefined') return true
    return document.visibilityState !== 'hidden'
  }

  async isFocused(): Promise<boolean> {
    if (typeof document === 'undefined') return true
    return document.hasFocus()
  }

  async isDecorated(): Promise<boolean> {
    // Returning true hides Clash Verge's custom desktop min/max/close buttons because
    // Synology DSM's native ExtJS AppWindow already renders window titlebar controls.
    return true
  }

  async setDecorations(_decorations: boolean): Promise<void> {}
  async setMinimizable(_minimizable: boolean): Promise<void> {}
  async setMaximizable(_maximizable: boolean): Promise<void> {}
  async setClosable(_closable: boolean): Promise<void> {}
  async setAlwaysOnTop(_alwaysOnTop: boolean): Promise<void> {}

  async setTitle(title: string): Promise<void> {
    if (typeof document !== 'undefined') {
      document.title = title
    }
  }

  async theme(): Promise<Theme | null> {
    if (
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function'
    ) {
      return window.matchMedia('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light'
    }
    return 'light'
  }

  async onResized(
    handler: (event: { payload: { width: number; height: number } }) => void,
  ): Promise<UnlistenFn> {
    if (typeof window === 'undefined') return () => {}
    const onResize = () => {
      handler({
        payload: {
          width: window.innerWidth,
          height: window.innerHeight,
        },
      })
    }
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }

  async onFocusChanged(
    handler: (event: { payload: boolean }) => void,
  ): Promise<UnlistenFn> {
    if (typeof window === 'undefined') return () => {}
    const onFocus = () => handler({ payload: true })
    const onBlur = () => handler({ payload: false })
    window.addEventListener('focus', onFocus)
    window.addEventListener('blur', onBlur)
    return () => {
      window.removeEventListener('focus', onFocus)
      window.removeEventListener('blur', onBlur)
    }
  }

  async onThemeChanged(
    handler: (event: { payload: Theme }) => void,
  ): Promise<UnlistenFn> {
    if (
      typeof window === 'undefined' ||
      typeof window.matchMedia !== 'function'
    ) {
      return () => {}
    }
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const listener = (ev: MediaQueryListEvent) => {
      handler({ payload: ev.matches ? 'dark' : 'light' })
    }
    mq.addEventListener('change', listener)
    return () => mq.removeEventListener('change', listener)
  }

  async onCloseRequested(
    _handler: (event: { preventDefault: () => void }) => void,
  ): Promise<UnlistenFn> {
    return () => {}
  }

  async onDragDropEvent(
    handler: (event: { payload: DragDropPayload }) => void,
  ): Promise<UnlistenFn> {
    if (typeof window === 'undefined') return () => {}

    const onDragEnter = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return
      e.preventDefault()
      handler({
        payload: {
          type: 'enter',
          paths: [],
          position: { x: e.clientX, y: e.clientY },
        },
      })
    }
    const onDragOver = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return
      e.preventDefault()
    }
    const onDragLeave = (e: DragEvent) => {
      handler({
        payload: {
          type: 'leave',
          paths: [],
          position: { x: e.clientX, y: e.clientY },
        },
      })
    }
    const onDrop = (e: DragEvent) => {
      const files = e.dataTransfer?.files
      if (!files || files.length === 0) return
      e.preventDefault()
      const paths = Array.from(files).map((file) => registerVirtualFile(file))
      handler({
        payload: {
          type: 'drop',
          paths,
          position: { x: e.clientX, y: e.clientY },
        },
      })
    }

    window.addEventListener('dragenter', onDragEnter)
    window.addEventListener('dragover', onDragOver)
    window.addEventListener('dragleave', onDragLeave)
    window.addEventListener('drop', onDrop)
    return () => {
      window.removeEventListener('dragenter', onDragEnter)
      window.removeEventListener('dragover', onDragOver)
      window.removeEventListener('dragleave', onDragLeave)
      window.removeEventListener('drop', onDrop)
    }
  }

  listen<T = unknown>(
    event: string,
    handler: EventCallback<T>,
  ): Promise<UnlistenFn> {
    return listen<T>(event, handler)
  }
}

export class WebviewWindow extends Window {}

const mainWebviewWindow = new WebviewWindow('main')

export function getCurrentWindow(): Window {
  return mainWebviewWindow
}

export function getCurrentWebviewWindow(): WebviewWindow {
  return mainWebviewWindow
}
