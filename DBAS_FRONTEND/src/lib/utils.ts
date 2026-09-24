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
    return url
  }
}
