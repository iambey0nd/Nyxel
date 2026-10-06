import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { BookOpen, ChevronDown, ChevronRight, ShieldCheck } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody } from '../components/ui/Card'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { Input } from '../components/ui/Input'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { cn } from '../lib/utils'
import { api } from '../lib/api'
import type { Severity } from '../lib/types'

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Info']

export function KnowledgePage() {
  const { data, isLoading } = useQuery({ queryKey: ['knowledge'], queryFn: api.getKnowledgeBase })
  const [query, setQuery] = useState('')
  const [activeSeverities, setActiveSeverities] = useState<Set<string>>(new Set(SEVERITIES))
  const [expanded, setExpanded] = useState<string | null>(null)

  const entries = (data?.entries ?? []).filter((e) => {
    if (!activeSeverities.has(e.severity)) return false
    if (!query.trim()) return true
    const q = query.toLowerCase()
    return e.title.toLowerCase().includes(q) || e.name.toLowerCase().includes(q) || e.cwe.toLowerCase().includes(q)
  })

  function toggleSeverity(sev: string) {
    setActiveSeverities((prev) => {
      const next = new Set(prev)
      next.has(sev) ? next.delete(sev) : next.add(sev)
      return next
    })
  }

  return (
    <AppShell title="Knowledge Base" subtitle="Every vulnerability class Nyxel detects, with impact and remediation">
      <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center">
        <Input placeholder="Search by name or CWE…" value={query} onChange={(e) => setQuery(e.target.value)} className="sm:max-w-xs" />
        <div className="flex flex-wrap items-center gap-2">
          {SEVERITIES.map((sev) => {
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
                {sev}
              </button>
            )
          })}
        </div>
      </div>

      <Card className="mb-10">
        <CardBody className="p-0">
          {isLoading ? (
            <div className="flex justify-center py-16">
              <Spinner className="size-6" />
            </div>
          ) : entries.length === 0 ? (
            <EmptyState icon={<BookOpen className="size-8" />} title="No matching entries" description="Try a different search or severity filter." />
          ) : (
            <div className="divide-y divide-border">
              {entries.map((e) => {
                const isOpen = expanded === e.name
                return (
                  <div key={e.name}>
                    <button
                      onClick={() => setExpanded(isOpen ? null : e.name)}
                      className="flex w-full items-center gap-4 px-5 py-3 text-left transition-colors hover:bg-surface-alt"
                    >
                      {isOpen ? (
                        <ChevronDown className="size-4 shrink-0 text-text-muted" />
                      ) : (
                        <ChevronRight className="size-4 shrink-0 text-text-muted" />
                      )}
                      <SeverityBadge severity={e.severity} size="sm" />
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium text-text">{e.title}</p>
                        <p className="truncate text-xs text-text-muted">{e.description}</p>
                      </div>
                      <Badge tone="neutral">{e.cwe || 'N/A'}</Badge>
                      <p className="w-16 shrink-0 text-right font-mono text-xs text-text-secondary">CVSS {e.cvss_score.toFixed(1)}</p>
                    </button>
                    {isOpen && (
                      <div className="space-y-4 border-t border-border bg-surface-alt/40 px-5 py-4">
                        <div>
                          <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-text-muted">Business Impact</p>
                          <p className="text-sm leading-relaxed text-text-secondary">{e.business_impact}</p>
                        </div>
                        <div>
                          <p className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-text-muted">
                            <ShieldCheck className="size-3.5" /> Remediation
                          </p>
                          <ul className="space-y-1.5">
                            {e.steps.map((s, i) => (
                              <li key={i} className="flex items-start gap-2 text-sm text-text-secondary">
                                <span className="mt-0.5 text-text-muted">{i + 1}.</span>
                                {s}
                              </li>
                            ))}
                          </ul>
                        </div>
                        {e.references.length > 0 && (
                          <div>
                            <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-text-muted">References</p>
                            <ul className="space-y-1">
                              {e.references.map((r) => (
                                <li key={r} className="text-xs text-text-muted">{r}</li>
                              ))}
                            </ul>
                          </div>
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
