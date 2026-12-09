import { Link, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Check, FileSearch, Globe, ShieldOff, Sparkles } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { DAST_MODULE_GROUPS } from '../lib/types'
import { api } from '../lib/api'

const DAST_MODULE_COUNT = DAST_MODULE_GROUPS.reduce((n, g) => n + g.modules.length, 0)

const TYPES = [
  {
    to: '/scan/new/code',
    kind: 'SAST' as const,
    icon: FileSearch,
    title: 'Code Review',
    description: 'Deep static analysis of your source code. No live environment needed.',
    points: ['Semgrep + secret + dependency scanning', 'No live environment required', 'Upload a codebase as a .zip'],
  },
  {
    to: '/scan/new/web',
    kind: 'DAST' as const,
    icon: Globe,
    title: 'Web App Pentest',
    description: 'Authenticated pentest of your running web app and APIs.',
    points: [`${DAST_MODULE_COUNT} live DAST attack modules`, 'Validated findings with PoCs', 'Auth, session & JWT testing'],
  },
]

export function ScanTypePage() {
  const navigate = useNavigate()
  // Hosted mode only: show what each scan costs and what's left.
  const { data: billing } = useQuery({ queryKey: ['billing'], queryFn: api.getBilling, retry: false })
  const metered = !!billing?.enabled && billing.metered

  return (
    <AppShell title="New Pentest" subtitle="Choose the type of assessment to run">
      {metered && (
        <p className="mb-4 text-sm text-text-secondary">
          Your workspace has <strong className="text-text">{billing.balance}</strong> credit
          {billing.balance === 1 ? '' : 's'}.{' '}
          <Link to="/billing" className="font-medium text-accent hover:underline">
            Buy credits
          </Link>
        </p>
      )}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {TYPES.map((t) => (
          <button
            key={t.to}
            onClick={() => navigate(t.to)}
            className="group flex flex-col rounded-xl border border-border bg-surface p-5 text-left transition-colors hover:border-accent/40 hover:bg-surface-alt"
          >
            <div className="flex items-start justify-between">
              <div className="flex size-10 items-center justify-center rounded-lg bg-accent-soft text-accent-text">
                <t.icon className="size-5" strokeWidth={1.75} />
              </div>
              <Sparkles className="size-4 text-text-muted opacity-0 transition-opacity group-hover:opacity-100" />
            </div>
            <h3 className="mt-4 flex items-center justify-between gap-2 text-base font-semibold text-text">
              {t.title}
              {metered && (
                <span className="text-xs font-medium text-text-muted">
                  {billing.costs[t.kind]} credit{billing.costs[t.kind] === 1 ? '' : 's'}
                </span>
              )}
            </h3>
            <p className="mt-1 text-sm text-text-secondary">{t.description}</p>
            <ul className="mt-4 space-y-1.5">
              {t.points.map((p) => (
                <li key={p} className="flex items-center gap-2 text-xs text-text-secondary">
                  <Check className="size-3.5 shrink-0 text-accent-text" />
                  {p}
                </li>
              ))}
            </ul>
          </button>
        ))}
      </div>

      <p className="mt-5 flex items-center gap-1.5 text-xs text-text-muted">
        <ShieldOff className="size-3.5" />
        Only scan targets or codebases you're authorized to test.
      </p>
    </AppShell>
  )
}
