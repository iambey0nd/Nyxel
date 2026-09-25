import clsx, { type ClassValue } from 'clsx'
import type { Severity } from './types'

export function cn(...inputs: ClassValue[]) {
  return clsx(inputs)
}

export function formatDuration(seconds: number): string {
  if (!seconds || seconds < 0) return '0s'
  const m = Math.floor(seconds / 60)
  const s = Math.round(seconds % 60)
  if (m === 0) return `${s}s`
  return `${m}m ${s}s`
}

export function formatTimestamp(ts: string): string {
  try {
    const d = new Date(ts.replace(' ', 'T'))
    if (isNaN(d.getTime())) return ts
    return d.toLocaleString(undefined, {
      month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit',
    })
  } catch {
    return ts
  }
}

export function severityRank(sev: string): number {
  const order: Record<string, number> = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1 }
  return order[sev] ?? 0
}

export function severityColorVars(sev: string): { fg: string; bg: string } {
  const s = sev as Severity
  const map: Record<Severity, { fg: string; bg: string }> = {
    Critical: { fg: 'text-critical', bg: 'bg-critical-soft' },
    High: { fg: 'text-high', bg: 'bg-high-soft' },
    Medium: { fg: 'text-medium', bg: 'bg-medium-soft' },
    Low: { fg: 'text-low', bg: 'bg-low-soft' },
    Info: { fg: 'text-info', bg: 'bg-info-soft' },
  }
  return map[s] ?? map.Info
}

export function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname
  } catch {
    try {
      // Bare "host:port" or "host/path" with no scheme -- URL() needs one.
      return new URL(`http://${url}`).hostname
    } catch {
      return url
    }
  }
}

const PRIVATE_IPV4_RANGES: [number, number][] = [
  // [start, end] as 32-bit ints, for 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 0/8
  [0x0a000000, 0x0affffff],
  [0x7f000000, 0x7fffffff],
  [0xa9fe0000, 0xa9feffff],
  [0xac100000, 0xac1fffff],
  [0xc0a80000, 0xc0a8ffff],
  [0x00000000, 0x00ffffff],
]

function ipv4ToInt(host: string): number | null {
  const parts = host.split('.')
  if (parts.length !== 4) return null
  let n = 0
  for (const p of parts) {
    const v = Number(p)
    if (!Number.isInteger(v) || v < 0 || v > 255) return null
    n = (n << 8) | v
  }
  return n >>> 0
}

// UI-only mirror of DBAS_Engine/core/domain_verification.py's
// is_public_hostname -- used to decide whether NewScanPage should show
// the domain-ownership-verification flow instead of the self-declared/
// signed-file authorization inputs. The backend re-checks independently
// on every scan start; this only controls what the form shows, so it
// being slightly conservative or wrong never bypasses real enforcement.
export function isPublicHostname(host: string): boolean {
  if (!host) return false
  const lower = host.toLowerCase()
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower.endsWith('.local')) return false
  if (lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return false
  const asInt = ipv4ToInt(lower)
  if (asInt !== null) {
    return !PRIVATE_IPV4_RANGES.some(([start, end]) => asInt >= start && asInt <= end)
  }
  if (!lower.includes('.')) return false
  return true
}
