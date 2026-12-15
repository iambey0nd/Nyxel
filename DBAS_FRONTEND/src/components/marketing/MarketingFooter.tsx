import { Link } from 'react-router-dom'

const LINKS = [
  { label: 'Features', to: '/features' },
  { label: 'Compliance', to: '/compliance' },
  { label: 'Pricing', to: '/pricing' },
  { label: 'Terms', to: '/legal/terms' },
  { label: 'Acceptable Use', to: '/legal/acceptable-use' },
  { label: 'Privacy', to: '/legal/privacy' },
  { label: 'Refunds', to: '/legal/refunds' },
]

export function MarketingFooter() {
  return (
    <footer className="flex flex-col items-center gap-4 border-t border-border px-6 py-8 text-center sm:flex-row sm:justify-between sm:text-left lg:px-10">
      <p className="text-xs text-text-muted">Nyxel — AI-Augmented Vulnerability Assessment & Penetration Testing Platform</p>
      <nav className="flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-xs text-text-secondary">
        {LINKS.map((l) => (
          <Link key={l.to} to={l.to} className="transition-colors hover:text-text">
            {l.label}
          </Link>
        ))}
      </nav>
    </footer>
  )
}
