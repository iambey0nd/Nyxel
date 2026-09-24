import { useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, PackageSearch } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody } from '../components/ui/Card'
import { SeverityBadge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api } from '../lib/api'
import { formatTimestamp } from '../lib/utils'

const SCA_MODULE = 'SCA Scanner'

interface DependencyFinding {
  scanId: string
  index: number
  target: string
  timestamp: string
  name: string
  severity: string
  cvss: number
  metric: string
}

export function SupplyChainPage() {
  const navigate = useNavigate()
  const { data: history, isLoading } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })

  const deps = useMemo<DependencyFinding[]>(() => {
    const rows: DependencyFinding[] = []
    for (const entry of history ?? []) {
      entry.findings.forEach((f, index) => {
        if (f.module !== SCA_MODULE) return
        rows.push({
          scanId: entry.scan_id,
          index,
          target: entry.target,
          timestamp: entry.timestamp,
          name: f.name,
          severity: f.severity,
          cvss: f.cvss_score,
          metric: f.metric,
        })
      })
    }
    return rows.sort((a, b) => b.cvss - a.cvss)
  }, [history])

  return (
    <AppShell title="Supply Chain" subtitle="Vulnerable third-party dependencies found across all pentests">
      <Card className="mb-10">
        <CardBody className="p-0">
          {isLoading ? (
            <div className="flex justify-center py-16">
              <Spinner className="size-6" />
            </div>
          ) : deps.length === 0 ? (
            <EmptyState
              icon={<PackageSearch className="size-8" />}
              title="No dependency vulnerabilities found"
              description="Run a Code Review pentest with the SCA Dependency Scanner module to check for outdated or vulnerable packages."
            />
          ) : (
            <div className="divide-y divide-border">
              {deps.map((d) => (
                <button
                  key={`${d.scanId}-${d.index}`}
                  onClick={() => navigate(`/scan/${d.scanId}/finding/${d.index}`)}
                  className="flex w-full items-center gap-4 px-5 py-3 text-left transition-colors hover:bg-surface-alt"
                >
                  <SeverityBadge severity={d.severity} size="sm" />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium text-text">{d.metric}</p>
                    <p className="truncate text-xs text-text-muted">
                      {d.target} · {formatTimestamp(d.timestamp)}
                    </p>
                  </div>
                  <p className="w-16 shrink-0 text-right font-mono text-xs text-text-secondary">CVSS {d.cvss.toFixed(1)}</p>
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
