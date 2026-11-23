import type { ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Cpu, MemoryStick } from 'lucide-react'
import { api } from '../../lib/api'

export function Topbar({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  const { data: stats } = useQuery({
    queryKey: ['system-stats'],
    queryFn: api.getSystemStats,
    refetchInterval: 8000,
    retry: false,
  })

  return (
    <header className="flex min-h-16 shrink-0 flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border bg-surface/80 px-6 py-2 backdrop-blur">
      <div className="min-w-0 flex-[1_1_12rem]">
        <h1 className="truncate text-base font-semibold text-text" title={title}>{title}</h1>
        {subtitle && <p className="truncate text-xs text-text-muted">{subtitle}</p>}
      </div>

      <div className="flex flex-wrap items-center justify-end gap-2 lg:gap-4">
        {stats && !stats.error && (
          <div className="hidden items-center gap-3 rounded-lg border border-border bg-surface-alt px-3 py-1.5 text-xs text-text-secondary lg:flex">
            <span className="flex items-center gap-1.5">
              <Cpu className="size-3.5 text-text-muted" />
              {stats.cpu_percent}%
            </span>
            <span className="h-3 w-px bg-border" />
            <span className="flex items-center gap-1.5">
              <MemoryStick className="size-3.5 text-text-muted" />
              {stats.memory_percent}%
            </span>
          </div>
        )}
        {actions}
      </div>
    </header>
  )
}
