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
    <header className="flex h-16 shrink-0 items-center justify-between border-b border-border bg-surface/80 px-6 backdrop-blur">
      <div>
        <h1 className="text-base font-semibold text-text">{title}</h1>
        {subtitle && <p className="text-xs text-text-muted">{subtitle}</p>}
      </div>

      <div className="flex items-center gap-4">
        {stats && !stats.error && (
          <div className="hidden items-center gap-3 rounded-lg border border-border bg-surface-alt px-3 py-1.5 text-xs text-text-secondary md:flex">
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
