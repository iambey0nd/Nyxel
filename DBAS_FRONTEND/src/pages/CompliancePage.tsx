import { MarketingHeader } from '../components/marketing/MarketingHeader'
import { MarketingFooter } from '../components/marketing/MarketingFooter'
import { COMPLIANCE_FRAMEWORKS } from '../lib/marketingContent'

export function CompliancePage() {
  return (
    <div className="min-h-screen bg-bg text-text">
      <MarketingHeader />

      <section className="px-6 pt-20 pb-16 text-center lg:px-10">
        <h1 className="mx-auto max-w-2xl text-4xl font-normal tracking-[-0.02em] lg:text-5xl">
          Mapped to the frameworks your auditors ask about
        </h1>
        <p className="mx-auto mt-5 max-w-xl text-base text-text-secondary">
          Every finding is automatically crosswalked by its CWE to the relevant control in each framework below — generated
          as part of the scan itself, not a separate exercise you do afterward.
        </p>
      </section>

      <section className="border-t border-border px-6 py-16 lg:px-10">
        <div className="mx-auto max-w-4xl space-y-4">
          {COMPLIANCE_FRAMEWORKS.map((fw) => (
            <div key={fw.name} className="flex flex-col gap-2 rounded-xl border border-border bg-surface p-6 sm:flex-row sm:items-start sm:gap-6">
              <div className="sm:w-56 sm:shrink-0">
                <p className="text-base font-semibold text-text">{fw.name}</p>
                <p className="text-xs text-text-muted">{fw.detail}</p>
              </div>
              <p className="text-sm leading-relaxed text-text-secondary">{fw.description}</p>
            </div>
          ))}
        </div>
      </section>

      <MarketingFooter />
    </div>
  )
}
