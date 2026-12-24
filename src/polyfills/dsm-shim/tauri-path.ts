export function sep(): string {
  return '/'
}

export async function join(...paths: string[]): Promise<string> {
  return paths
    .filter((p) => p != null && p !== '')
    .join('/')
    .replace(/\/{2,}/g, '/')
}

export async function appDataDir(): Promise<string> {
  return '/var/packages/clash-verge/var'
}

export async function appConfigDir(): Promise<string> {
  return '/var/packages/clash-verge/var'
}
