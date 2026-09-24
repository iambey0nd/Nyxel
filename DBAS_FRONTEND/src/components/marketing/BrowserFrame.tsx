import type { ReactNode } from 'react'

export function BrowserFrame({ url, children }: { url: string; children: ReactNode }) {
  return (
    <div className="overflow-hidden rounded-xl border border-border bg-surface shadow-[var(--shadow-card-hover)]">
      <div className="flex items-center gap-3 border-b border-border bg-surface-alt px-4 py-2.5">
        <div className="flex gap-1.5">
          <span className="size-2.5 rounded-full bg-critical/60" />
          <span className="size-2.5 rounded-full bg-medium/60" />
          <span className="size-2.5 rounded-full bg-success/60" />
        </div>
        <div className="flex-1 rounded-md bg-bg px-3 py-1 text-center font-mono text-[11px] text-text-muted">{url}</div>
      </div>
      <div className="bg-bg p-4 sm:p-6">{children}</div>
    </div>
  )
}
