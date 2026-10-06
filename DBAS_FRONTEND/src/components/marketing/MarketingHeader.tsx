import { Link, NavLink, useNavigate } from 'react-router-dom'
import { ShieldCheck, ArrowRight } from 'lucide-react'
import { Button } from '../ui/Button'
import { useAuth } from '../../lib/auth'
import { cn } from '../../lib/utils'

const NAV_LINKS = [
  { label: 'Features', to: '/features' },
  { label: 'Compliance', to: '/compliance' },
  { label: 'Pricing', to: '/pricing' },
]

export function MarketingHeader() {
  const navigate = useNavigate()
  const { user } = useAuth()

  return (
    <header className="sticky top-0 z-10 flex h-16 items-center justify-between border-b border-border bg-bg/90 px-6 backdrop-blur lg:px-10">
      <Link to="/" className="flex items-center gap-2">
        <div className="flex size-7 items-center justify-center rounded-md bg-accent text-white">
          <ShieldCheck className="size-4" strokeWidth={2.5} />
        </div>
        <span className="text-base font-bold text-text">Nyxel</span>
      </Link>

      <nav className="hidden items-center gap-8 text-sm md:flex">
        {NAV_LINKS.map((link) => (
          <NavLink
            key={link.to}
            to={link.to}
            className={({ isActive }) => cn('transition-colors', isActive ? 'text-text font-medium' : 'text-text-secondary hover:text-text')}
          >
            {link.label}
          </NavLink>
        ))}
      </nav>

      <div className="flex items-center gap-3">
        <Button variant="ghost" size="sm" onClick={() => navigate(user ? '/dashboard' : '/login')}>
          {user ? 'Dashboard' : 'Sign in'}
        </Button>
        <Button
          size="sm"
          icon={<ArrowRight className="size-3.5" />}
          onClick={() => navigate(user ? '/scan/new' : '/login')}
        >
          Start testing
        </Button>
      </div>
    </header>
  )
}
