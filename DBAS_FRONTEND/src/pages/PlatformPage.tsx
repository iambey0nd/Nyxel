import { useEffect, useRef, useState } from 'react'
import { Navigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Ban, Building2, Search, X } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Spinner } from '../components/ui/Misc'
import { api, ApiError } from '../lib/api'
import { useAuth } from '../lib/auth'
import { formatMoney } from './BillingPage'

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <Card>
      <CardBody className="py-4">
        <p className="text-xs font-medium uppercase tracking-wide text-text-muted">{label}</p>
        <p className="mt-1 text-2xl font-bold text-text">{value}</p>
      </CardBody>
    </Card>
  )
}

function money(totals: Record<string, number> | undefined) {
  const entries = Object.entries(totals ?? {})
  return entries.length ? entries.map(([c, a]) => formatMoney(a, c)).join(' + ') : '—'
}

function shortDate(iso: string | null) {
  return iso ? new Date(iso).toLocaleDateString() : ''
}

export function PlatformPage() {
  const { user, isLoading } = useAuth()
  const [q, setQ] = useState('')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<string | null>(null)

  const enabled = !!user?.is_platform_admin
  const { data: overview } = useQuery({ queryKey: ['platform-overview'], queryFn: api.platformOverview, enabled })
  const { data: rows, isLoading: loadingRows } = useQuery({
    queryKey: ['platform-workspaces', search],
    queryFn: () => api.platformWorkspaces(search),
    enabled,
  })

  if (isLoading) return null
  if (!enabled) return <Navigate to="/dashboard" replace />

  return (
    <AppShell title="Platform" subtitle="Every customer workspace on this server">
      <div className="space-y-4 pb-10">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Stat label="Workspaces" value={overview?.workspaces ?? '—'} />
          <Stat label="Sign-ups (30d)" value={overview?.signups_30d ?? '—'} />
          <Stat label="Scans (30d)" value={overview?.scans_30d ?? '—'} />
          <Stat
            label="Running / queued"
            value={overview ? `${overview.running_scans} / ${overview.queued_scans}` : '—'}
          />
        </div>
        <Card>
          <CardBody className="flex flex-wrap gap-x-8 gap-y-2 py-4 text-sm text-text-secondary">
            <span>
              Revenue (30d): <strong className="text-text">{money(overview?.revenue_30d)}</strong>
            </span>
            <span>
              Revenue (all time): <strong className="text-text">{money(overview?.revenue)}</strong>
            </span>
            <span>
              Users: <strong className="text-text">{overview?.users ?? '—'}</strong>
            </span>
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Workspaces" subtitle="Newest first, up to 200" action={<Building2 className="size-4 text-text-muted" />} />
          <CardBody className="space-y-3">
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                setSearch(q.trim())
              }}
            >
              <Input
                className="flex-1"
                placeholder="Search by workspace name or member email"
                value={q}
                onChange={(e) => setQ(e.target.value)}
                icon={<Search className="size-4" />}
              />
              <Button type="submit" variant="secondary">
                Search
              </Button>
            </form>
            {loadingRows ? (
              <div className="flex justify-center py-8">
                <Spinner />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-text-muted">
                      <th className="pb-2 font-medium">Workspace</th>
                      <th className="pb-2 font-medium">Owner</th>
                      <th className="pb-2 text-right font-medium">Members</th>
                      <th className="pb-2 text-right font-medium">Scans</th>
                      <th className="pb-2 text-right font-medium">Credits</th>
                      <th className="pb-2 font-medium">Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(rows ?? []).map((w) => (
                      <tr
                        key={w.id}
                        onClick={() => setSelected(w.id)}
                        className="cursor-pointer border-t border-border hover:bg-surface-alt"
                      >
                        <td className="py-2 pr-3 text-text">
                          <span className="flex flex-wrap items-center gap-1.5">
                            {w.name}
                            {w.is_operator && <Badge tone="accent">Operator</Badge>}
                            {w.suspended && <Badge tone="muted">Suspended</Badge>}
                          </span>
                        </td>
                        <td className="py-2 pr-3 break-all text-text-secondary">{w.owner_email}</td>
                        <td className="py-2 text-right text-text-secondary">{w.members}</td>
                        <td className="py-2 text-right text-text-secondary">{w.scans}</td>
                        <td className="py-2 text-right text-text-secondary">{w.is_operator ? '∞' : w.balance}</td>
                        <td className="py-2 pl-3 whitespace-nowrap text-text-secondary">{shortDate(w.created_at)}</td>
                      </tr>
                    ))}
                    {rows && rows.length === 0 && (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-text-muted">
                          No workspaces match.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </CardBody>
        </Card>

        {selected && <WorkspacePanel id={selected} onClose={() => setSelected(null)} />}
      </div>
    </AppShell>
  )
}

function WorkspacePanel({ id, onClose }: { id: string; onClose: () => void }) {
  const queryClient = useQueryClient()
  const { data: ws } = useQuery({ queryKey: ['platform-workspace', id], queryFn: () => api.platformWorkspace(id) })
  const [delta, setDelta] = useState('')
  const [note, setNote] = useState('')
  const [reason, setReason] = useState('')
  const panelRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    panelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }, [id, ws?.id])

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['platform-workspace', id] })
    queryClient.invalidateQueries({ queryKey: ['platform-workspaces'] })
    queryClient.invalidateQueries({ queryKey: ['platform-overview'] })
  }
  const adjust = useMutation({
    mutationFn: () => api.platformAdjustCredits(id, parseInt(delta, 10), note || 'Manual adjustment'),
    onSuccess: () => {
      setDelta('')
      setNote('')
      refresh()
    },
  })
  const suspend = useMutation({
    mutationFn: (suspended: boolean) => api.platformSetSuspended(id, suspended, reason),
    onSuccess: refresh,
  })

  if (!ws) {
    return (
      <Card>
        <CardBody className="flex justify-center py-8">
          <Spinner />
        </CardBody>
      </Card>
    )
  }

  return (
    <div ref={panelRef}>
      <Card className="border-accent/40">
        <CardHeader
          title={ws.name}
          subtitle={`Created ${shortDate(ws.created_at)} · ${ws.members.length} member${ws.members.length === 1 ? '' : 's'}`}
          action={
            <button type="button" onClick={onClose} aria-label="Close" className="text-text-muted hover:text-text">
              <X className="size-4" />
            </button>
          }
        />
        <CardBody className="space-y-6">
          {ws.suspended_at && (
            <p className="rounded-md bg-critical-soft px-3 py-2 text-sm text-critical">
              Suspended {shortDate(ws.suspended_at)}
              {ws.suspended_reason ? `: ${ws.suspended_reason}` : ''}
            </p>
          )}

          <section className="space-y-2">
            <h3 className="text-sm font-semibold text-text">Members</h3>
            <ul className="space-y-1 text-sm text-text-secondary">
              {ws.members.map((m) => (
                <li key={m.id} className="flex flex-wrap items-center gap-2">
                  <span className="break-all">{m.email}</span>
                  <Badge tone="muted">{m.role}</Badge>
                  {!m.email_verified && <Badge tone="muted">Unverified</Badge>}
                  {!m.is_active && <Badge tone="muted">Deactivated</Badge>}
                </li>
              ))}
            </ul>
          </section>

          {!ws.is_operator && (
            <section className="space-y-2">
              <h3 className="text-sm font-semibold text-text">Credits: {ws.balance}</h3>
              <form
                className="flex flex-wrap items-end gap-2"
                onSubmit={(e) => {
                  e.preventDefault()
                  if (parseInt(delta, 10)) adjust.mutate()
                }}
              >
                <Input
                  className="w-28"
                  label="Add / remove"
                  type="number"
                  value={delta}
                  onChange={(e) => setDelta(e.target.value)}
                  placeholder="e.g. 5 or -2"
                />
                <Input className="min-w-48 flex-1" label="Note (shown to the customer)" value={note} onChange={(e) => setNote(e.target.value)} />
                <Button type="submit" variant="secondary" loading={adjust.isPending}>
                  Apply
                </Button>
              </form>
              {adjust.isError && (
                <p className="text-xs text-critical">{adjust.error instanceof ApiError ? adjust.error.message : 'Failed.'}</p>
              )}
            </section>
          )}

          {!ws.is_operator && (
            <section className="space-y-2">
              <h3 className="text-sm font-semibold text-text">Suspension</h3>
              <p className="text-xs text-text-muted">
                Suspending signs every member out, blocks sign-in and new scans, and stops the workspace’s running and queued
                scans.
              </p>
              {ws.suspended_at ? (
                <Button variant="secondary" loading={suspend.isPending} onClick={() => suspend.mutate(false)}>
                  Lift suspension
                </Button>
              ) : (
                <div className="flex flex-wrap items-end gap-2">
                  <Input className="min-w-48 flex-1" label="Reason (internal)" value={reason} onChange={(e) => setReason(e.target.value)} />
                  <Button variant="danger" icon={<Ban className="size-4" />} loading={suspend.isPending} onClick={() => suspend.mutate(true)}>
                    Suspend workspace
                  </Button>
                </div>
              )}
            </section>
          )}

          <section className="space-y-2">
            <h3 className="text-sm font-semibold text-text">Recent scans</h3>
            {ws.scans.length === 0 ? (
              <p className="text-sm text-text-muted">None yet.</p>
            ) : (
              <ul className="space-y-1 text-sm text-text-secondary">
                {ws.scans.map((s) => (
                  <li key={s.id} className="flex flex-wrap items-center gap-2">
                    <Badge tone="muted">{s.type ?? 'scan'}</Badge>
                    <span className="min-w-0 break-all">{s.target}</span>
                    <span className="text-xs text-text-muted">
                      {s.status} · {shortDate(s.created_at)}
                      {s.credits ? ` · ${s.credits} credit${s.credits === 1 ? '' : 's'}` : ''}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="space-y-2">
            <h3 className="text-sm font-semibold text-text">Payments</h3>
            {ws.payments.length === 0 ? (
              <p className="text-sm text-text-muted">None.</p>
            ) : (
              <ul className="space-y-1 text-sm text-text-secondary">
                {ws.payments.map((p) => (
                  <li key={p.id}>
                    {formatMoney(p.amount, p.currency)} · {p.credits} credits · {p.status} · {shortDate(p.created_at)}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </CardBody>
      </Card>
    </div>
  )
}
