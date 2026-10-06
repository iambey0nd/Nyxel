import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, ListChecks } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody } from '../components/ui/Card'
import { SeverityBadge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { cn } from '../lib/utils'
import { api } from '../lib/api'
import { formatTimestamp } from '../lib/utils'
import type { Severity } from '../lib/types'

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Info']

interface FlatFinding {
  scanId: string
  index: number
  target: string
  timestamp: string
  name: string
  module: string
  severity: string
  cvss: number
  confidence?: number
}

export function FindingsPage() {
  const navigate = useNavigate()
  const { data: history, isLoading } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })
  const [activeSeverities, setActiveSeverities] = useState<Set<string>>(new Set(SEVERITIES))

  const flat = useMemo<FlatFinding[]>(() => {
    const rows: FlatFinding[] = []
    for (const entry of history ?? []) {
      entry.findings.forEach((f, index) => {
        rows.push({
          scanId: entry.scan_id,
          index,
          // Same "prefer the friendly repo/zip name over the raw server-
          // side extraction path" rule as ReportPage.tsx/RepositoriesPage.tsx.
          target: entry.codebase_filename || entry.target,
          timestamp: entry.timestamp,
          name: f.name,
          module: f.module,
          severity: f.severity,
          cvss: f.cvss_score,
          confidence: f.confidence,
        })
      })
    }
    return rows.sort((a, b) => b.cvss - a.cvss)
  }, [history])

  const filtered = flat.filter((f) => activeSeverities.has(f.severity))

  function toggleSeverity(sev: string) {
    setActiveSeverities((prev) => {
      const next = new Set(prev)
      next.has(sev) ? next.delete(sev) : next.add(sev)
      return next
    })
  }

  return (
    <AppShell title="Findings" subtitle="Every vulnerability found across all pentests">
      <div className="mb-4 flex flex-wrap items-center gap-2">
        {SEVERITIES.map((sev) => {
          const count = flat.filter((f) => f.severity === sev).length
          const active = activeSeverities.has(sev)
          return (
            <button
              key={sev}
              onClick={() => toggleSeverity(sev)}
              className={cn(
                'rounded-md border px-2.5 py-1 text-xs font-medium transition-colors',
                active ? 'border-accent/40 bg-accent-soft text-accent-text' : 'border-border text-text-muted hover:text-text'
              )}
            >
              {sev} · {count}
            </button>
          )
        })}
      </div>

      <Card className="mb-10">
        <CardBody className="p-0">
          {isLoading ? (
            <div className="flex justify-center py-16">
              <Spinner className="size-6" />
            </div>
          ) : filtered.length === 0 ? (
            <EmptyState
              icon={<ListChecks className="size-8" />}
              title="No findings"
              description="Nothing matches the selected severities, or no pentests have found anything yet."
            />
          ) : (
            <div className="divide-y divide-border">
              {filtered.map((f) => (
                <button
                  key={`${f.scanId}-${f.index}`}
                  onClick={() => navigate(`/scan/${f.scanId}/finding/${f.index}`)}
                  className="flex w-full items-center gap-4 px-5 py-3 text-left transition-colors hover:bg-surface-alt"
                >
                  <SeverityBadge severity={f.severity} size="sm" />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium text-text">{f.name}</p>
                    <p className="truncate text-xs text-text-muted">
                      {f.target} · {f.module} · {formatTimestamp(f.timestamp)}
                    </p>
                  </div>
                  <div className="w-24 shrink-0 text-right">
                    <p className="font-mono text-xs text-text-secondary">CVSS {f.cvss.toFixed(1)}</p>
                    {typeof f.confidence === 'number' && (
                      <p
                        className={cn(
                          'font-mono text-[11px]',
                          f.confidence >= 90 ? 'text-success' : f.confidence >= 72 ? 'text-high' : 'text-text-muted'
                        )}
                        title="How confident Nyxel is this finding is real, based on how it was detected"
                      >
                        {f.confidence}% confidence
                      </p>
                    )}
                  </div>
                  <ChevronRight className="size-4 shrink-0 text-text-muted" />
                </button>
              ))}
            </div>
          )}
        </CardBody>
      </Card>
    </AppShell>
  )
}
