import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Check } from 'lucide-react'
import { MarketingHeader } from '../components/marketing/MarketingHeader'
import { MarketingFooter } from '../components/marketing/MarketingFooter'
import { Button } from '../components/ui/Button'
import { Spinner } from '../components/ui/Misc'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { SALES_EMAIL } from '../lib/marketingContent'
import { formatMoney } from './BillingPage'

const SCAN_LABELS = { DAST: 'Web app pentest', SAST: 'Code review', NETWORK: 'Network scan' } as const

export function PricingPage() {
  const navigate = useNavigate()
  const { user } = useAuth()
  const { data: plans, isLoading } = useQuery({ queryKey: ['public-plans'], queryFn: api.publicPlans, retry: false })

  const start = () => navigate(user ? '/billing' : '/login')
  const dastCost = Math.max(1, plans?.costs.DAST ?? 2)
  const sastCost = Math.max(1, plans?.costs.SAST ?? 1)
  // The pack with the best price per credit gets the highlight.
  const best = plans?.packs.reduce<string | null>((bestId, p) => {
    const current = plans.packs.find((x) => x.id === bestId)
    return !current || p.amount / p.credits < current.amount / current.credits ? p.id : bestId
  }, null)

  return (
    <div className="min-h-screen bg-bg text-text">
      <MarketingHeader />

      <section className="px-6 pt-20 pb-12 text-center lg:px-10">
        <h1 className="mx-auto max-w-2xl text-4xl font-normal tracking-[-0.02em] lg:text-5xl">Pay per pentest</h1>
        <p className="mx-auto mt-5 max-w-xl text-base text-text-secondary">
          Buy credits, spend them on scans. No subscription, and credits never expire.
          {plans && plans.trial_credits > 0 && (
            <>
              {' '}
              Your first {plans.trial_credits >= dastCost ? 'web app pentest is' : `${plans.trial_credits} credits are`} free.
            </>
          )}
        </p>
      </section>

      <section className="border-t border-border px-6 py-14 lg:px-10">
        {isLoading || !plans ? (
          <div className="flex justify-center py-10">{isLoading ? <Spinner /> : <p className="text-sm text-text-muted">Pricing is unavailable right now.</p>}</div>
        ) : (
          <div className="mx-auto max-w-5xl space-y-10">
            <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
              {plans.packs.map((pack) => {
                const highlighted = pack.id === best && plans.packs.length > 1
                return (
                  <div
                    key={pack.id}
                    className={`flex flex-col rounded-xl border p-6 ${highlighted ? 'border-accent bg-accent-soft' : 'border-border bg-surface'}`}
                  >
                    {highlighted && (
                      <span className="mb-3 w-fit rounded-full bg-accent px-2.5 py-0.5 text-[11px] font-semibold text-white">Best value</span>
                    )}
                    <h3 className="text-base font-semibold text-text">{pack.name}</h3>
                    <p className="mt-4 text-3xl font-bold text-text">{formatMoney(pack.amount, pack.currency)}</p>
                    <p className="mt-1 text-sm text-text-secondary">{pack.credits} credits</p>
                    <ul className="mt-5 flex-1 space-y-2">
                      {[
                        `${Math.floor(pack.credits / dastCost)} web app pentests`,
                        `or ${Math.floor(pack.credits / sastCost)} code reviews`,
                        `${formatMoney(Math.round(pack.amount / Math.floor(pack.credits / dastCost)), pack.currency)} per web app pentest`,
                      ].map((f) => (
                        <li key={f} className="flex items-start gap-2 text-xs text-text-secondary">
                          <Check className="mt-0.5 size-3.5 shrink-0 text-accent-text" />
                          {f}
                        </li>
                      ))}
                    </ul>
                    <Button className="mt-6" variant={highlighted ? 'primary' : 'secondary'} onClick={start}>
                      {user ? 'Buy credits' : 'Start free'}
                    </Button>
                  </div>
                )
              })}
            </div>

            <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
              <div className="rounded-xl border border-border bg-surface p-6">
                <h3 className="text-base font-semibold text-text">What a scan costs</h3>
                <ul className="mt-4 space-y-2 text-sm text-text-secondary">
                  {(Object.keys(SCAN_LABELS) as (keyof typeof SCAN_LABELS)[]).map((k) => (
                    <li key={k} className="flex justify-between gap-4">
                      <span>{SCAN_LABELS[k]}</span>
                      <span className="font-medium text-text">
                        {plans.costs[k]} credit{plans.costs[k] === 1 ? '' : 's'}
                      </span>
                    </li>
                  ))}
                </ul>
                <p className="mt-4 text-xs text-text-muted">
                  Every scan includes the PDF report, proof-of-concept evidence and remediation guidance. A scan that fails on
                  our side is refunded automatically.
                </p>
              </div>
              <div className="flex flex-col rounded-xl border border-border bg-surface p-6">
                <h3 className="text-base font-semibold text-text">Enterprise</h3>
                <p className="mt-2 flex-1 text-sm text-text-secondary">
                  Self-hosted deployment so your data never leaves your infrastructure, unlimited seats and scans, and a
                  support agreement.
                </p>
                <Button
                  className="mt-6 w-fit"
                  variant="secondary"
                  onClick={() => (window.location.href = `mailto:${SALES_EMAIL}?subject=Nyxel Enterprise`)}
                >
                  Contact sales
                </Button>
              </div>
            </div>
          </div>
        )}
      </section>

      <MarketingFooter />
    </div>
  )
}
