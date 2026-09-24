import { useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Globe } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody } from '../components/ui/Card'
import { SeverityBadge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api } from '../lib/api'
import { formatTimestamp, hostnameOf, severityRank } from '../lib/utils'

interface DomainRow {
  hostname: string
  scanCount: number
  lastScanned: string
  worstSeverity: string
}

export function DomainsPage() {
  const navigate = useNavigate()
  const { data: history, isLoading } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })

  const domains = useMemo<DomainRow[]>(() => {
    const byHost = new Map<string, DomainRow>()
    for (const entry of history ?? []) {
      const host = hostnameOf(entry.target)
      const worst = entry.findings.reduce((acc, f) => (severityRank(f.severity) > severityRank(acc) ? f.severity : acc), 'Info')
      const existing = byHost.get(host)
      if (!existing) {
        byHost.set(host, { hostname: host, scanCount: 1, lastScanned: entry.timestamp, worstSeverity: worst })
      } else {
        existing.scanCount += 1
        if (new Date(entry.timestamp) > new Date(existing.lastScanned)) existing.lastScanned = entry.timestamp
        if (severityRank(worst) > severityRank(existing.worstSeverity)) existing.worstSeverity = worst
      }
    }
    return [...byHost.values()].sort((a, b) => new Date(b.lastScanned).getTime() - new Date(a.lastScanned).getTime())
  }, [history])

  return (
    <AppShell title="Domains" subtitle="Every target that's been pentested, derived from scan history">
      <Card className="mb-10">
        <CardBody className="p-0">
          {isLoading ? (
            <div className="flex justify-center py-16">
              <Spinner className="size-6" />
            </div>
          ) : domains.length === 0 ? (
            <EmptyState icon={<Globe className="size-8" />} title="No targets yet" description="Domains appear here once a pentest has run." />
          ) : (
            <div className="divide-y divide-border">
              {domains.map((d) => (
                <button
                  key={d.hostname}
                  onClick={() => navigate('/pentests')}
                  className="flex w-full items-center gap-4 px-5 py-3.5 text-left transition-colors hover:bg-surface-alt"
                >
                  <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-surface-alt text-text-muted">
                    <Globe className="size-3.5" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium text-text">{d.hostname}</p>
                    <p className="text-xs text-text-muted">Last scanned {formatTimestamp(d.lastScanned)}</p>
                  </div>
                  <SeverityBadge severity={d.worstSeverity} size="sm" />
                  <p className="w-24 shrink-0 text-right text-xs text-text-secondary">{d.scanCount} pentest(s)</p>
                </button>
              ))}
            </div>
          )}
        </CardBody>
      </Card>
    </AppShell>
  )
}
