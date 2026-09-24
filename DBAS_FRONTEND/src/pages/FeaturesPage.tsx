import { MarketingHeader } from '../components/marketing/MarketingHeader'
import { MarketingFooter } from '../components/marketing/MarketingFooter'
import { FEATURES } from '../lib/marketingContent'

export function FeaturesPage() {
  return (
    <div className="min-h-screen bg-bg text-text">
      <MarketingHeader />

      <section className="px-6 pt-20 pb-16 text-center lg:px-10">
        <h1 className="mx-auto max-w-2xl text-4xl font-normal tracking-[-0.02em] lg:text-5xl">Built for real assessments, not checkbox scans</h1>
        <p className="mx-auto mt-5 max-w-xl text-base text-text-secondary">
          Live exploitation, static analysis, exploit chaining, and compliance mapping — all in one engine.
        </p>
      </section>

      <section className="border-t border-border px-6 py-16 lg:px-10">
        <div className="mx-auto grid max-w-5xl grid-cols-1 gap-6 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((f) => (
            <div key={f.title} className="rounded-xl border border-border bg-surface p-6">
              <div className="flex size-10 items-center justify-center rounded-lg bg-accent-soft text-accent-text">
                <f.icon className="size-5" strokeWidth={1.75} />
              </div>
              <h3 className="mt-4 text-base font-semibold">{f.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-text-secondary">{f.description}</p>
            </div>
          ))}
        </div>
      </section>

      <MarketingFooter />
    </div>
  )
}
