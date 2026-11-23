import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import { AlertTriangle, ArrowUpRight, ArrowRight, ShieldPlus, Sparkles, Target } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { SeverityBadge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { formatDuration, formatTimestamp, hostnameOf } from '../lib/utils'

export function DashboardPage() {
  const navigate = useNavigate()
  const { user } = useAuth()
  const { data: history, isLoading } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })

  const canLaunch = user?.role === 'admin' || user?.role === 'analyst'
  const scans = [...(history ?? [])].reverse()
  const totalCritical = scans.reduce((acc, s) => acc + s.summary.critical, 0)
  const uniqueTargets = new Set(scans.map((s) => hostnameOf(s.target))).size
  const recent = scans.slice(0, 6)

  const chartData = [...scans]
    .reverse()
    .slice(-14)
    .map((s) => ({
      label: formatTimestamp(s.timestamp).split(',')[0],
      Critical: s.summary.critical,
      High: s.summary.high,
      Medium: s.summary.medium,
    }))

  return (
    <AppShell
      title="Dashboard"
      subtitle="Security posture across every pentest"
      actions={
        canLaunch && (
          <Button size="sm" icon={<ShieldPlus className="size-4" />} onClick={() => navigate('/scan/new')}>
            New Pentest
          </Button>
        )
      }
    >
      <div className="space-y-5 pb-10">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <StatCard icon={<Sparkles className="size-4" />} label="Total Pentests" value={isLoading ? null : scans.length} />
          <StatCard icon={<Target className="size-4" />} label="Unique Targets" value={isLoading ? null : uniqueTargets} />
          <StatCard
            icon={<AlertTriangle className="size-4" />}
            label="Critical Findings"
            value={isLoading ? null : totalCritical}
            tone={totalCritical > 0 ? 'critical' : 'default'}
          />
        </div>

        {chartData.length > 1 && (
          <Card>
            <CardHeader title="Findings Trend" subtitle="Critical / High / Medium severity findings by scan" />
            <CardBody className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>
                  <defs>
                    <linearGradient id="critGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#f87171" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#f87171" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border)" vertical={false} />
                  <XAxis dataKey="label" tick={{ fontSize: 11, fill: 'var(--color-text-muted)' }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fontSize: 11, fill: 'var(--color-text-muted)' }} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      background: 'var(--color-surface)',
                      border: '1px solid var(--color-border)',
                      borderRadius: 8,
                      fontSize: 12,
                    }}
                  />
                  <Area type="monotone" dataKey="Critical" stroke="#f87171" fill="url(#critGrad)" strokeWidth={2} />
                  <Area type="monotone" dataKey="High" stroke="#fb923c" fill="none" strokeWidth={2} />
                  <Area type="monotone" dataKey="Medium" stroke="#fbbf24" fill="none" strokeWidth={1.5} strokeDasharray="4 3" />
                </AreaChart>
              </ResponsiveContainer>
            </CardBody>
          </Card>
        )}

        <Card>
          <CardHeader
            title="Recent Pentests"
            subtitle={isLoading ? 'Loading…' : `${scans.length} total`}
            action={
              scans.length > 0 && (
                <button
                  onClick={() => navigate('/pentests')}
                  className="flex items-center gap-1 text-xs font-medium text-accent-text hover:underline"
                >
                  View all <ArrowRight className="size-3" />
                </button>
              )
            }
          />
          <CardBody className="p-0">
            {isLoading ? (
              <div className="flex justify-center py-16">
                <Spinner className="size-6" />
              </div>
            ) : recent.length === 0 ? (
              <EmptyState
                icon={<Target className="size-8" />}
                title="No pentests yet"
                description={
                  canLaunch
                    ? 'Launch your first security assessment to see results here.'
                    : 'No pentests have been run yet. Ask an admin or analyst to launch one.'
                }
                action={
                  canLaunch && (
                    <Button icon={<ShieldPlus className="size-4" />} onClick={() => navigate('/scan/new')}>
                      New Pentest
                    </Button>
                  )
                }
              />
            ) : (
              <div className="divide-y divide-border">
                {recent.map((s) => (
                  <button
                    key={s.scan_id}
                    onClick={() => navigate(`/scan/${s.scan_id}/report`)}
                    className="flex w-full items-center gap-4 px-5 py-3.5 text-left transition-colors hover:bg-surface-alt"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium text-text">{s.codebase_filename || s.target}</p>
                      <p className="text-xs text-text-muted">
                        {formatTimestamp(s.timestamp)} · {formatDuration(s.scan_duration_seconds)}
                      </p>
                    </div>
                    <div className="flex shrink-0 gap-1.5">
                      {s.summary.critical > 0 && <SeverityBadge severity="Critical" size="sm" />}
                      {s.summary.high > 0 && <SeverityBadge severity="High" size="sm" />}
                    </div>
                    <p className="w-16 shrink-0 text-right text-sm font-semibold text-text">{s.summary.total_findings} findings</p>
                    <ArrowUpRight className="size-4 shrink-0 text-text-muted" />
                  </button>
                ))}
              </div>
            )}
          </CardBody>
        </Card>
      </div>
    </AppShell>
  )
}

function StatCard({
  icon,
  label,
  value,
  tone = 'default',
}: {
  icon: React.ReactNode
  label: string
  value: number | null
  tone?: 'default' | 'critical'
}) {
  return (
    <Card>
      <CardBody className="flex items-center gap-3 py-5">
        <div
          className={
            tone === 'critical'
              ? 'flex size-10 items-center justify-center rounded-lg bg-critical-soft text-critical'
              : 'flex size-10 items-center justify-center rounded-lg bg-accent-soft text-accent-text'
          }
        >
          {icon}
        </div>
        <div>
          <p className="text-xs text-text-muted">{label}</p>
          <p className="text-2xl font-bold text-text">{value ?? '—'}</p>
        </div>
      </CardBody>
    </Card>
  )
}
