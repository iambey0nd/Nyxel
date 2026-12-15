import { useState } from 'react'
import { NavLink, useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  LayoutDashboard,
  ScanSearch,
  ListChecks,
  GitPullRequest,
  Boxes,
  Container,
  GitBranch,
  Globe,
  Radar,
  Network,
  BookOpen,
  Plug,
  Code2,
  Users,
  Settings,
  Lock,
  LogOut,
  ShieldCheck,
  ChevronUp,
  CreditCard,
  Building2,
} from 'lucide-react'
import { cn } from '../../lib/utils'
import { api } from '../../lib/api'
import { useAuth, useInvalidateAuth } from '../../lib/auth'
import type { Role } from '../../lib/types'

interface NavItem {
  to?: string
  label: string
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>
  roles?: Role[]
  locked?: boolean
  /** Shown only in hosted (SaaS) mode. */
  saasOnly?: boolean
  /** Shown only to hosted-mode operators. */
  platformOnly?: boolean
}

const GROUPS: NavItem[][] = [
  [
    { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/pentests', label: 'Pentests', icon: ScanSearch },
    { to: '/findings', label: 'Findings', icon: ListChecks },
    { to: '/pr-reviews', label: 'PR Reviews', icon: GitPullRequest },
  ],
  [
    { to: '/supply-chain', label: 'Supply Chain', icon: Boxes },
    { label: 'Containers', icon: Container, locked: true },
  ],
  [
    { to: '/repositories', label: 'Repositories', icon: GitBranch },
    { to: '/domains', label: 'Domains', icon: Globe },
    { to: '/asset-discovery', label: 'Asset Discovery', icon: Radar },
    { to: '/networks', label: 'Networks', icon: Network },
  ],
  [
    { to: '/knowledge', label: 'Knowledge', icon: BookOpen },
    { to: '/integrations', label: 'Integrations', icon: Plug },
    { to: '/developers', label: 'API', icon: Code2 },
  ],
  [
    { to: '/team', label: 'Team', icon: Users, roles: ['admin'] },
    { to: '/billing', label: 'Billing', icon: CreditCard, saasOnly: true },
    { to: '/platform', label: 'Platform', icon: Building2, platformOnly: true },
    { to: '/settings', label: 'Settings', icon: Settings },
  ],
]

export function Sidebar() {
  const { user } = useAuth()
  const navigate = useNavigate()
  const invalidateAuth = useInvalidateAuth()
  const [menuOpen, setMenuOpen] = useState(false)
  const { data: setupStatus } = useQuery({ queryKey: ['setup-required'], queryFn: api.setupRequired, staleTime: 60_000 })
  const isSaas = setupStatus?.mode === 'saas'

  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      invalidateAuth()
      navigate('/login')
    },
  })

  return (
    <aside className="flex h-screen w-56 shrink-0 flex-col border-r border-border bg-bg">
      <div className="flex h-14 items-center gap-2 px-4">
        <div className="flex size-6 items-center justify-center rounded-md bg-accent text-white">
          <ShieldCheck className="size-3.5" strokeWidth={2.5} />
        </div>
        <p className="text-sm font-semibold leading-tight text-text">Nyxel</p>
      </div>

      <nav className="flex-1 space-y-3 overflow-y-auto px-2 pt-2 pb-3">
        {GROUPS.map((group, gi) => {
          const visible = group.filter(
            (item) =>
              (!item.roles || (user && item.roles.includes(user.role))) &&
              (!item.saasOnly || isSaas) &&
              (!item.platformOnly || !!user?.is_platform_admin),
          )
          if (visible.length === 0) return null
          return (
            <div key={gi} className={cn('space-y-0.5', gi > 0 && 'border-t border-border pt-3')}>
              {visible.map((item) =>
                item.locked || !item.to ? (
                  <div
                    key={item.label}
                    title="Coming soon"
                    className="flex cursor-default items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] font-medium text-text-muted/60"
                  >
                    <item.icon className="size-4" strokeWidth={1.75} />
                    <span className="flex-1">{item.label}</span>
                    <Lock className="size-3" strokeWidth={2} />
                  </div>
                ) : (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/dashboard'}
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] font-medium transition-colors',
                        isActive ? 'bg-surface-alt text-text' : 'text-text-secondary hover:bg-surface-alt hover:text-text'
                      )
                    }
                  >
                    <item.icon className="size-4" strokeWidth={1.75} />
                    {item.label}
                  </NavLink>
                )
              )}
            </div>
          )
        })}
      </nav>

      {user && (
        <div className="relative border-t border-border p-2">
          {menuOpen && (
            <div className="absolute inset-x-2 bottom-[calc(100%-2px)] mb-1 overflow-hidden rounded-md border border-border bg-surface shadow-[var(--shadow-popover)]">
              <button
                onClick={() => logout.mutate()}
                className="flex w-full items-center gap-2 px-3 py-2 text-left text-[13px] text-text-secondary transition-colors hover:bg-surface-alt hover:text-critical"
              >
                <LogOut className="size-3.5" />
                Sign out
              </button>
            </div>
          )}
          <button
            onClick={() => setMenuOpen((v) => !v)}
            className="flex w-full items-center gap-2 rounded-md p-1.5 text-left transition-colors hover:bg-surface-alt"
          >
            <div className="flex size-6 shrink-0 items-center justify-center rounded-full bg-accent-soft text-[10px] font-semibold text-accent-text">
              {user.name.slice(0, 2).toUpperCase()}
            </div>
            <div className="min-w-0 flex-1">
              <p className="truncate text-[13px] font-medium text-text">{user.name}</p>
              <p className="truncate text-[10px] text-text-muted">
                {user.workspace ? `${user.workspace.name} · ` : ''}
                <span className="capitalize">{user.role}</span>
              </p>
            </div>
            <ChevronUp className={cn('size-3.5 shrink-0 text-text-muted transition-transform', menuOpen && 'rotate-180')} />
          </button>
        </div>
      )}
    </aside>
  )
}
