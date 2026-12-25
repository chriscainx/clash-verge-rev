import {
  emit,
  emitTo,
  listen,
  once,
  type EventCallback,
  type UnlistenFn,
} from './tauri-event'
import { registerVirtualFile } from './tauri-plugins'

export type Theme = 'light' | 'dark'

export type ResizeDirection =
  | 'East'
  | 'North'
  | 'NorthEast'
  | 'NorthWest'
  | 'South'
  | 'SouthEast'
  | 'SouthWest'
  | 'West'

export interface PhysicalPosition {
  type: 'Physical'
  x: number
  y: number
}

export interface PhysicalSize {
  type: 'Physical'
  width: number
  height: number
}

export interface ScaleFactorChanged {
  scaleFactor: number
  size: PhysicalSize
}

export interface CloseRequestedEvent {
  preventDefault: () => void
  isPreventDefault: () => boolean
}

export interface DragDropPayload {
  type: 'enter' | 'over' | 'drop' | 'leave'
  paths: string[]
  position: { x: number; y: number }
}

export class Window {
  readonly label: string

  constructor(label = 'main', _options?: Record<string, unknown>) {
    this.label = label
  }

  static getCurrent(): Window {
    return mainWebviewWindow
  }

  static async getByLabel(label: string): Promise<Window | null> {
    return label === mainWebviewWindow.label ? mainWebviewWindow : null
  }

  static async getAll(): Promise<Window[]> {
    return [mainWebviewWindow]
  }

  async scaleFactor(): Promise<number> {
    return typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1
  }

  async innerPosition(): Promise<PhysicalPosition> {
    return { type: 'Physical', x: 0, y: 0 }
  }

  async outerPosition(): Promise<PhysicalPosition> {
    return { type: 'Physical', x: 0, y: 0 }
  }

  async innerSize(): Promise<PhysicalSize> {
    return {
      type: 'Physical',
      width: typeof window !== 'undefined' ? window.innerWidth : 1040,
      height: typeof window !== 'undefined' ? window.innerHeight : 700,
    }
  }

  async outerSize(): Promise<PhysicalSize> {
    return this.innerSize()
  }

  async isFullscreen(): Promise<boolean> {
    return typeof document !== 'undefined' && Boolean(document.fullscreenElement)
  }

  async isMinimized(): Promise<boolean> {
    if (typeof document === 'undefined') return false
    return document.visibilityState === 'hidden'
  }

  async isMaximized(): Promise<boolean> {
    if (typeof document !== 'undefined' && document.fullscreenElement) {
      return true
    }
    return false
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

  async isResizable(): Promise<boolean> {
    return true
  }

  async isMaximizable(): Promise<boolean> {
    return true
  }

  async isMinimizable(): Promise<boolean> {
    return true
  }

  async isClosable(): Promise<boolean> {
    return true
  }

  async isVisible(): Promise<boolean> {
    if (typeof document === 'undefined') return true
    return document.visibilityState !== 'hidden'
  }

  async isEnabled(): Promise<boolean> {
    return true
  }

  async isAlwaysOnTop(): Promise<boolean> {
    return false
  }

  async title(): Promise<string> {
    return typeof document !== 'undefined'
      ? document.title || 'Clash Verge'
      : 'Clash Verge'
  }

  async activityName(): Promise<string> {
    return ''
  }

  async sceneIdentifier(): Promise<string> {
    return ''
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

  async minimize(): Promise<void> {}
  async unminimize(): Promise<void> {}
  async close(): Promise<void> {}
  async destroy(): Promise<void> {}
  async show(): Promise<void> {}
  async hide(): Promise<void> {}
  async center(): Promise<void> {}

  async setFocus(): Promise<void> {
    if (typeof window !== 'undefined') window.focus()
  }

  async requestUserAttention(_requestType: number | null): Promise<void> {}
  async setResizable(_resizable: boolean): Promise<void> {}
  async setEnabled(_enabled: boolean): Promise<void> {}
  async setDecorations(_decorations: boolean): Promise<void> {}
  async setMinimizable(_minimizable: boolean): Promise<void> {}
  async setMaximizable(_maximizable: boolean): Promise<void> {}
  async setClosable(_closable: boolean): Promise<void> {}
  async setShadow(_enable: boolean): Promise<void> {}
  async setEffects(_effects: unknown): Promise<void> {}
  async clearEffects(): Promise<void> {}
  async setAlwaysOnTop(_alwaysOnTop: boolean): Promise<void> {}
  async setAlwaysOnBottom(_alwaysOnBottom: boolean): Promise<void> {}
  async setContentProtected(_protected: boolean): Promise<void> {}
  async setSize(_size: unknown): Promise<void> {}
  async setMinSize(_size?: unknown): Promise<void> {}
  async setMaxSize(_size?: unknown): Promise<void> {}
  async setSizeConstraints(_constraints?: unknown): Promise<void> {}
  async setPosition(_position: unknown): Promise<void> {}
  async setFullscreen(fullscreen: boolean): Promise<void> {
    if (fullscreen) {
      await this.maximize()
    } else {
      await this.unmaximize()
    }
  }
  async setFullscreenOnMonitor(_position: unknown): Promise<void> {}
  async setSimpleFullscreen(fullscreen: boolean): Promise<void> {
    await this.setFullscreen(fullscreen)
  }
  async setFocusable(_focusable: boolean): Promise<void> {}
  async setIcon(_icon: unknown): Promise<void> {}
  async setSkipTaskbar(_skip: boolean): Promise<void> {}
  async setCursorGrab(_grab: boolean): Promise<void> {}
  async setCursorVisible(_visible: boolean): Promise<void> {}
  async setCursorIcon(_icon: string): Promise<void> {}
  async setBackgroundColor(_color: unknown): Promise<void> {}
  async setCursorPosition(_position: unknown): Promise<void> {}
  async setIgnoreCursorEvents(_ignore: boolean): Promise<void> {}
  async startDragging(): Promise<void> {}
  async startResizeDragging(_direction: ResizeDirection | string): Promise<void> {}
  async setBadgeCount(_count?: number): Promise<void> {}
  async setBadgeLabel(_label?: string): Promise<void> {}
  async setOverlayIcon(_icon?: unknown): Promise<void> {}
  async setProgressBar(_state: unknown): Promise<void> {}
  async setVisibleOnAllWorkspaces(_visible: boolean): Promise<void> {}
  async setTitleBarStyle(_style: string): Promise<void> {}

  async setTheme(theme?: Theme | null): Promise<void> {
    if (typeof document !== 'undefined' && document.documentElement) {
      if (theme === 'dark' || theme === 'light') {
        document.documentElement.style.colorScheme = theme
      } else {
        document.documentElement.style.removeProperty('color-scheme')
      }
    }
  }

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
    handler: (event: { payload: PhysicalSize }) => void,
  ): Promise<UnlistenFn> {
    if (typeof window === 'undefined') return () => {}
    const onResize = () => {
      handler({
        payload: {
          type: 'Physical',
          width: window.innerWidth,
          height: window.innerHeight,
        },
      })
    }
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }

  async onMoved(
    _handler: (event: { payload: PhysicalPosition }) => void,
  ): Promise<UnlistenFn> {
    return () => {}
  }

  async onScaleChanged(
    _handler: (event: { payload: ScaleFactorChanged }) => void,
  ): Promise<UnlistenFn> {
    return () => {}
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
    _handler: (event: CloseRequestedEvent) => void | Promise<void>,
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

  once<T = unknown>(
    event: string,
    handler: EventCallback<T>,
  ): Promise<UnlistenFn> {
    return once<T>(event, handler)
  }

  emit(event: string, payload?: unknown): Promise<void> {
    return emit(event, payload)
  }

  emitTo(target: string, event: string, payload?: unknown): Promise<void> {
    return emitTo(target, event, payload)
  }
}

export class WebviewWindow extends Window {
  static override getCurrent(): WebviewWindow {
    return mainWebviewWindow
  }

  static override async getByLabel(
    label: string,
  ): Promise<WebviewWindow | null> {
    return label === mainWebviewWindow.label ? mainWebviewWindow : null
  }

  static override async getAll(): Promise<WebviewWindow[]> {
    return [mainWebviewWindow]
  }

  async position(): Promise<PhysicalPosition> {
    return this.innerPosition()
  }

  async size(): Promise<PhysicalSize> {
    return this.innerSize()
  }

  async setAutoResize(_autoResize: boolean): Promise<void> {}
  async setZoom(_scaleFactor: number): Promise<void> {}
  async reparent(_window: Window | WebviewWindow | string): Promise<void> {}
  async clearAllBrowsingData(): Promise<void> {}
}

const mainWebviewWindow = new WebviewWindow('main')

export function getCurrentWindow(): Window {
  return mainWebviewWindow
}

export function getCurrentWebviewWindow(): WebviewWindow {
  return mainWebviewWindow
}

export async function getAllWindows(): Promise<Window[]> {
  return [mainWebviewWindow]
}

export async function getAllWebviewWindows(): Promise<WebviewWindow[]> {
  return [mainWebviewWindow]
}
