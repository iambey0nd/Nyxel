import { Link } from 'react-router-dom'

const LINKS = [
  { label: 'Features', to: '/features' },
  { label: 'Compliance', to: '/compliance' },
  { label: 'Pricing', to: '/pricing' },
]

export function MarketingFooter() {
  return (
    <footer className="flex flex-col items-center gap-4 border-t border-border px-6 py-8 text-center sm:flex-row sm:justify-between sm:text-left lg:px-10">
      <p className="text-xs text-text-muted">Nyxel — AI-Augmented Vulnerability Assessment & Penetration Testing Platform</p>
      <nav className="flex items-center gap-6 text-xs text-text-secondary">
        {LINKS.map((l) => (
          <Link key={l.to} to={l.to} className="transition-colors hover:text-text">
            {l.label}
          </Link>
        ))}
      </nav>
    </footer>
  )
}
