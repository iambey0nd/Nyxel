import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronRight, PackageSearch, ShieldCheck } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody } from '../components/ui/Card'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api } from '../lib/api'
import { formatTimestamp, severityRank } from '../lib/utils'
import type { SupplyChainDependency } from '../lib/types'

function ReachabilityBadge({ reachability }: { reachability: SupplyChainDependency['reachability'] }) {
  if (reachability === 'imported') {
    return <Badge tone="accent">Imported</Badge>
  }
  if (reachability === 'not_imported') {
    return <Badge tone="muted">No import found</Badge>
  }
  return <Badge tone="neutral">Reachability unchecked</Badge>
}

export function SupplyChainPage() {
  const { data, isLoading } = useQuery({ queryKey: ['supply-chain'], queryFn: api.getSupplyChain })
  const [expanded, setExpanded] = useState<Set<string>>(new Set())

  const deps = useMemo(() => {
    const rows = data?.dependencies ?? []
    return [...rows].sort((a, b) => severityRank(b.severity) - severityRank(a.severity))
  }, [data])

  function toggle(key: string) {
    setExpanded((prev) => {
      const next = new Set(prev)
      next.has(key) ? next.delete(key) : next.add(key)
      return next
    })
  }

  return (
    <AppShell
      title="Supply Chain"
      subtitle="Known-CVE dependencies found across all pentests, with direct/transitive attribution and import reachability"
    >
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
              description="Run a Code Review pentest with the SCA Dependency Scanner module to check for outdated or vulnerable packages, direct or transitive."
            />
          ) : (
            <div className="divide-y divide-border">
              {deps.map((d) => {
                const key = `${d.cve}::${d.library}::${d.manifest_file}`
                const isOpen = expanded.has(key)
                return (
                  <div key={key}>
                    <button
                      onClick={() => toggle(key)}
                      className="flex w-full items-center gap-4 px-5 py-3 text-left transition-colors hover:bg-surface-alt"
                    >
                      {isOpen ? (
                        <ChevronDown className="size-4 shrink-0 text-text-muted" />
                      ) : (
                        <ChevronRight className="size-4 shrink-0 text-text-muted" />
                      )}
                      <SeverityBadge severity={d.severity} size="sm" />
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium text-text">
                          {d.library}@{d.version} <span className="text-text-muted">— {d.cve}</span>
                        </p>
                        <p className="truncate text-xs text-text-muted">
                          {d.scan_label || d.scan_target} · <span className="font-mono">{manifestLabel(d.manifest_file)}</span> ·{' '}
                          {formatTimestamp(d.last_seen)}
                        </p>
                      </div>
                      <Badge tone={d.is_direct ? 'neutral' : 'muted'}>
                        {d.is_direct ? 'Direct' : d.introduced_by ? `Via ${d.introduced_by}` : 'Transitive'}
                      </Badge>
                      <ReachabilityBadge reachability={d.reachability} />
                    </button>
                    {isOpen && (
                      <div className="space-y-3 border-t border-border bg-surface-alt/50 px-5 py-4 text-sm">
                        <p className="text-text-secondary">{d.description}</p>
                        <div className="grid grid-cols-1 gap-x-8 gap-y-2 sm:grid-cols-2">
                          <div>
                            <p className="text-[11px] uppercase tracking-wide text-text-muted">Installed version</p>
                            <p className="font-mono text-xs text-text">{d.version}</p>
                          </div>
                          <div>
                            <p className="text-[11px] uppercase tracking-wide text-text-muted">Fixed version</p>
                            <p className="font-mono text-xs text-text">
                              {d.fixed_version || 'Not published by the advisory'}
                            </p>
                          </div>
                          <div className="sm:col-span-2">
                            <p className="text-[11px] uppercase tracking-wide text-text-muted">Manifest</p>
                            <p className="truncate font-mono text-xs text-text">{manifestLabel(d.manifest_file)}</p>
                          </div>
                        </div>
                        {d.reachability === 'imported' && (
                          <p className="flex items-center gap-1.5 text-xs text-accent-text">
                            <ShieldCheck className="size-3.5 shrink-0" />
                            Application source imports this package — prioritize the fix.
                          </p>
                        )}
                        {d.reachability === 'not_imported' && (
                          <p className="text-xs text-text-muted">
                            No import of this package was found in application source. This does not mean it's
                            unused — dynamic imports, reflection, or framework auto-wiring can evade this check —
                            but it's a lower-confidence signal than a confirmed import.
                          </p>
                        )}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </CardBody>
      </Card>
    </AppShell>
  )
}

// Manifests from Code Review scans live under the server's
// uploads/<uuid>/codebase/ folder; show the path inside the repo instead.
function manifestLabel(path: string): string {
  const marker = '/codebase/'
  const i = path.indexOf(marker)
  return i >= 0 ? path.slice(i + marker.length) : path
}
