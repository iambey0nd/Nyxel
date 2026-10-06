import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Check } from 'lucide-react'
import { MarketingHeader } from '../components/marketing/MarketingHeader'
import { MarketingFooter } from '../components/marketing/MarketingFooter'
import { Button } from '../components/ui/Button'
import { cn } from '../lib/utils'
import { useAuth } from '../lib/auth'
import { PLANS, SALES_EMAIL, CURRENCIES, type Currency } from '../lib/marketingContent'

export function PricingPage() {
  const navigate = useNavigate()
  const { user } = useAuth()
  const [currency, setCurrency] = useState<Currency>('USD')

  return (
    <div className="min-h-screen bg-bg text-text">
      <MarketingHeader />

      <section className="px-6 pt-20 pb-16 text-center lg:px-10">
        <h1 className="mx-auto max-w-2xl text-4xl font-normal tracking-[-0.02em] lg:text-5xl">Simple, predictable pricing</h1>
        <p className="mx-auto mt-5 max-w-xl text-base text-text-secondary">No per-vulnerability fees. No surprise overages.</p>

        <div className="mx-auto mt-6 inline-flex rounded-lg border border-border bg-surface p-1">
          {CURRENCIES.map((c) => (
            <button
              key={c.code}
              onClick={() => setCurrency(c.code)}
              className={cn(
                'rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
                currency === c.code ? 'bg-accent text-white' : 'text-text-secondary hover:text-text'
              )}
            >
              {c.label}
            </button>
          ))}
        </div>
      </section>

      <section className="border-t border-border px-6 py-16 lg:px-10">
        <div className="mx-auto grid max-w-5xl grid-cols-1 gap-6 lg:grid-cols-3">
          {PLANS.map((plan) => (
            <div
              key={plan.name}
              className={`flex flex-col rounded-xl border p-6 ${plan.highlighted ? 'border-accent bg-accent-soft' : 'border-border bg-surface'}`}
            >
              {plan.highlighted && (
                <span className="mb-3 w-fit rounded-full bg-accent px-2.5 py-0.5 text-[11px] font-semibold text-white">Most popular</span>
              )}
              <h3 className="text-base font-semibold text-text">{plan.name}</h3>
              <p className="mt-1 text-xs text-text-secondary">{plan.description}</p>
              <p className="mt-5 flex items-baseline gap-1">
                <span className="text-3xl font-bold text-text">{plan.price[currency]}</span>
                {plan.period && <span className="text-sm text-text-muted">{plan.period}</span>}
              </p>
              <ul className="mt-5 flex-1 space-y-2">
                {plan.features.map((f) => (
                  <li key={f} className="flex items-start gap-2 text-xs text-text-secondary">
                    <Check className="mt-0.5 size-3.5 shrink-0 text-accent-text" />
                    {f}
                  </li>
                ))}
              </ul>
              <Button
                className="mt-6"
                variant={plan.highlighted ? 'primary' : 'secondary'}
                onClick={() =>
                  plan.cta.kind === 'mailto'
                    ? (window.location.href = `mailto:${SALES_EMAIL}?subject=Nyxel Enterprise`)
                    : navigate(user ? '/dashboard' : '/login')
                }
              >
                {plan.cta.label}
              </Button>
            </div>
          ))}
        </div>
      </section>

      <MarketingFooter />
    </div>
  )
}
