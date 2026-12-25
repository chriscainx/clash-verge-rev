import { getVergeConfig } from './cmds'
import {
  getCachedLanguage,
  initializeLanguage,
  resolveLanguage,
  resolveSupportedLanguage,
} from './i18n'

let vergeConfigCache: IVergeConfig | null | undefined

const detectSystemTheme = (): 'light' | 'dark' => {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function')
    return 'light'
  return window.matchMedia('(prefers-color-scheme: dark)').matches
    ? 'dark'
    : 'light'
}

const getThemeModeFromWindow = (): IVergeConfig['theme_mode'] | undefined => {
  if (typeof window === 'undefined') return undefined
  const mode = (
    window as typeof window & {
      __VERGE_INITIAL_THEME_MODE?: unknown
    }
  ).__VERGE_INITIAL_THEME_MODE
  if (mode === 'light' || mode === 'dark' || mode === 'system') {
    return mode
  }
  return undefined
}

export const resolveThemeMode = (
  vergeConfig?: IVergeConfig | null,
): 'light' | 'dark' => {
  const initialMode = vergeConfig?.theme_mode ?? getThemeModeFromWindow()
  if (initialMode === 'dark' || initialMode === 'light') {
    return initialMode
  }
  return detectSystemTheme()
}

export const setPreloadConfig = (config: IVergeConfig | null) => {
  vergeConfigCache = config
}

export const getPreloadConfig = () => vergeConfigCache

const PRELOAD_TIMEOUT_MS = 3000

const preloadConfig = async () => {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    const timeoutPromise = new Promise<null>((resolve) => {
      timer = setTimeout(() => {
        console.warn(
          `[preload.ts] getVergeConfig timed out after ${PRELOAD_TIMEOUT_MS}ms; continuing UI mount`,
        )
        resolve(null)
      }, PRELOAD_TIMEOUT_MS)
    })
    const config = await Promise.race([getVergeConfig(), timeoutPromise])
    setPreloadConfig(config)
    return config
  } catch (error) {
    console.warn('[preload.ts] Failed to read Verge config:', error)
    setPreloadConfig(null)
    return null
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

export const preloadAppData = async () => {
  const config = await preloadConfig()
  const initialLanguage =
    resolveSupportedLanguage(config?.language ?? undefined) ??
    getCachedLanguage() ??
    resolveLanguage(
      typeof navigator !== 'undefined' ? navigator.language : undefined,
    )
  await initializeLanguage(initialLanguage)
  const initialThemeMode = resolveThemeMode(config)
  return { initialThemeMode }
}
