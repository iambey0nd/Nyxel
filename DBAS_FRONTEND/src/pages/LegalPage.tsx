import { Link, Navigate, useParams } from 'react-router-dom'
import { MarketingHeader } from '../components/marketing/MarketingHeader'
import { MarketingFooter } from '../components/marketing/MarketingFooter'
import { LEGAL_DOCS, LEGAL_DRAFT, LEGAL_UPDATED } from '../lib/legalContent'

export function LegalPage() {
  const { doc: slug } = useParams<{ doc: string }>()
  const doc = slug ? LEGAL_DOCS[slug] : undefined
  if (!doc) return <Navigate to="/" replace />

  return (
    <div className="min-h-screen bg-bg text-text">
      <MarketingHeader />
      <main className="mx-auto max-w-3xl px-4 py-12 sm:px-6">
        {LEGAL_DRAFT && (
          <p className="mb-6 rounded-md border border-medium/40 bg-medium-soft px-3 py-2 text-xs text-text">
            Draft: this document hasn’t been finalized or reviewed by a lawyer yet.
          </p>
        )}
        <h1 className="text-3xl font-semibold tracking-tight">{doc.title}</h1>
        <p className="mt-2 text-xs text-text-muted">Last updated: {LEGAL_UPDATED}</p>
        <p className="mt-6 text-sm leading-relaxed text-text-secondary">{doc.intro}</p>
        {doc.sections.map((section) => (
          <section key={section.heading} className="mt-8">
            <h2 className="text-base font-semibold text-text">{section.heading}</h2>
            {section.paragraphs?.map((p) => (
              <p key={p} className="mt-3 text-sm leading-relaxed text-text-secondary">
                {p}
              </p>
            ))}
            {section.bullets && (
              <ul className="mt-3 list-disc space-y-2 pl-5 text-sm leading-relaxed text-text-secondary">
                {section.bullets.map((b) => (
                  <li key={b}>{b}</li>
                ))}
              </ul>
            )}
          </section>
        ))}
        <nav className="mt-12 flex flex-wrap gap-x-5 gap-y-2 border-t border-border pt-6 text-xs text-text-secondary">
          {Object.values(LEGAL_DOCS).map((d) => (
            <Link key={d.slug} to={`/legal/${d.slug}`} className="hover:text-text">
              {d.title}
            </Link>
          ))}
        </nav>
      </main>
      <MarketingFooter />
    </div>
  )
}
