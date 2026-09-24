import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronRight, FileText, Radar } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody } from '../components/ui/Card'
import { Badge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api } from '../lib/api'
import { formatTimestamp, hostnameOf } from '../lib/utils'

export function AssetDiscoveryPage() {
  const { data, isLoading } = useQuery({ queryKey: ['assets'], queryFn: api.getAssets })
  const [expanded, setExpanded] = useState<Set<string>>(new Set())

  const grouped = useMemo(() => {
    const assets = data?.assets ?? []
    const byHost = new Map<string, typeof assets>()
    for (const a of assets) {
      const host = hostnameOf(a.url)
      if (!byHost.has(host)) byHost.set(host, [])
      byHost.get(host)!.push(a)
    }
    return [...byHost.entries()].sort((a, b) => b[1].length - a[1].length)
  }, [data])

  function toggle(host: string) {
    setExpanded((prev) => {
      const next = new Set(prev)
      next.has(host) ? next.delete(host) : next.add(host)
      return next
    })
  }

  const totalAssets = data?.assets.length ?? 0

  return (
    <AppShell title="Asset Discovery" subtitle="Every endpoint, page, and form discovered during reconnaissance">
      {isLoading ? (
        <Card>
          <CardBody className="flex justify-center py-16">
            <Spinner className="size-6" />
          </CardBody>
        </Card>
      ) : totalAssets === 0 ? (
        <Card>
          <CardBody>
            <EmptyState
              icon={<Radar className="size-8" />}
              title="No assets discovered yet"
              description="Run a Web App Pentest with the Automated Reconnaissance module to map a target's endpoints, forms, and pages."
            />
          </CardBody>
        </Card>
      ) : (
        <div className="mb-10 space-y-3">
          {grouped.map(([host, assets]) => (
            <Card key={host}>
              <button
                onClick={() => toggle(host)}
                className="flex w-full items-center gap-3 px-5 py-4 text-left"
              >
                {expanded.has(host) ? (
                  <ChevronDown className="size-4 shrink-0 text-text-muted" />
                ) : (
                  <ChevronRight className="size-4 shrink-0 text-text-muted" />
                )}
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-semibold text-text">{host}</p>
                  <p className="text-xs text-text-muted">{assets.length} asset(s) discovered</p>
                </div>
              </button>
              {expanded.has(host) && (
                <CardBody className="p-0">
                  <div className="divide-y divide-border border-t border-border">
                    {assets.map((a) => (
                      <div key={a.url} className="flex items-center gap-3 px-5 py-3">
                        <FileText className="size-3.5 shrink-0 text-text-muted" />
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-xs font-mono text-text">{a.url}</p>
                          <p className="text-[11px] text-text-muted">Last seen {formatTimestamp(a.last_seen)}</p>
                        </div>
                        {a.forms > 0 && <Badge tone="neutral">{a.forms} form{a.forms > 1 ? 's' : ''}</Badge>}
                        {a.has_query_params && <Badge tone="accent">params</Badge>}
                      </div>
                    ))}
                  </div>
                </CardBody>
              )}
            </Card>
          ))}
        </div>
      )}
    </AppShell>
  )
}
