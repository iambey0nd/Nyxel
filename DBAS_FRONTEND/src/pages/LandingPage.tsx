import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, Sparkles, Target, AlertTriangle, ArrowUpRight, ShieldCheck } from 'lucide-react'
import { MarketingHeader } from '../components/marketing/MarketingHeader'
import { MarketingFooter } from '../components/marketing/MarketingFooter'
import { BrowserFrame } from '../components/marketing/BrowserFrame'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { CodeBlock } from '../components/ui/CodeBlock'
import { useAuth } from '../lib/auth'

export function LandingPage() {
  const navigate = useNavigate()
  const { user } = useAuth()
  const [target, setTarget] = useState('')

  function handleStart() {
    if (!user) {
      navigate('/login')
    } else if (target.trim()) {
      navigate('/scan/new/web', { state: { target: target.trim() } })
    } else {
      navigate('/scan/new')
    }
  }

  return (
    <div className="min-h-screen bg-bg text-text">
      <MarketingHeader />

      <section className="relative overflow-hidden px-6 pt-28 pb-24 text-center lg:pt-36">
        <div
          className="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[600px]"
          style={{ background: 'radial-gradient(ellipse 60% 50% at 50% 0%, var(--color-accent-soft), transparent 70%)' }}
        />
        <h1 className="mx-auto max-w-3xl text-5xl leading-tight font-normal tracking-[-0.02em] lg:text-6xl">
          Real Exploits.
          <br />
          Not Just Findings.
        </h1>
        <p className="mx-auto mt-6 max-w-xl text-lg text-text-secondary">
          Nyxel runs live DAST and SAST assessments against your app, chains vulnerabilities into
          real attack paths, and hands you a PoC and a fix — not a CVE list.
        </p>

        <div className="mx-auto mt-10 flex max-w-2xl flex-col gap-3 sm:flex-row">
          <Input
            placeholder="https://staging.yourapp.com"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className="flex-1"
            inputClassName="h-12 text-base"
          />
          <Button size="lg" icon={<ArrowRight className="size-4" />} onClick={handleStart}>
            Start testing
          </Button>
        </div>
        <p className="mt-3 text-xs text-text-muted">Only scan targets you're authorized to test.</p>
      </section>

      {/* Platform preview */}
      <section className="border-t border-border px-6 py-20 lg:px-10">
        <div className="mx-auto max-w-4xl text-center">
          <h2 className="text-3xl font-normal tracking-[-0.02em]">Your full-stack security platform</h2>
          <p className="mx-auto mt-3 max-w-lg text-base text-text-secondary">
            One dashboard for every assessment — DAST, Code Review, findings, and every target you've ever tested.
          </p>
        </div>

        <div className="mx-auto mt-12 max-w-4xl">
          <BrowserFrame url="app.nyxel.security/dashboard">
            <div className="grid grid-cols-3 gap-3">
              <MiniStat icon={<Sparkles className="size-3.5" />} label="Total Pentests" value="45" />
              <MiniStat icon={<Target className="size-3.5" />} label="Unique Targets" value="7" />
              <MiniStat icon={<AlertTriangle className="size-3.5" />} label="Critical Findings" value="30" tone="critical" />
            </div>
            <div className="mt-4 space-y-2 rounded-lg border border-border bg-surface p-3">
              {[
                { target: 'https://staging.acme.com', sev: 'Critical', findings: 6 },
                { target: 'https://api.acme.com/v2', sev: 'High', findings: 4 },
                { target: 'acme-backend (Code Review)', sev: 'Medium', findings: 2 },
              ].map((row) => (
                <div key={row.target} className="flex items-center gap-3 rounded-md px-2 py-2 text-left">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-xs font-medium text-text">{row.target}</p>
                  </div>
                  <SeverityBadge severity={row.sev} size="sm" />
                  <p className="w-16 shrink-0 text-right text-xs font-semibold text-text">{row.findings} found</p>
                  <ArrowUpRight className="size-3.5 shrink-0 text-text-muted" />
                </div>
              ))}
            </div>
          </BrowserFrame>
        </div>
      </section>

      {/* Finding -> fix preview */}
      <section className="border-t border-border px-6 py-20 lg:px-10">
        <div className="mx-auto max-w-4xl text-center">
          <h2 className="text-3xl font-normal tracking-[-0.02em]">From finding to fix in seconds</h2>
          <p className="mx-auto mt-3 max-w-lg text-base text-text-secondary">
            Every confirmed vulnerability comes with a reproducible PoC and concrete, CWE-specific remediation — not just a
            severity label.
          </p>
        </div>

        <div className="mx-auto mt-12 max-w-4xl">
          <BrowserFrame url="app.nyxel.security/scan/.../finding/0">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity="Critical" />
              <Badge tone="neutral">CWE-89</Badge>
              <Badge tone="neutral">CVSS 9.8</Badge>
            </div>
            <h3 className="mt-3 text-left text-lg font-semibold text-text">SQL Injection</h3>
            <div className="mt-4 flex gap-4 border-b border-border text-left text-xs font-medium text-text-muted">
              <span className="border-b-2 border-accent pb-2 text-accent-text">Overview</span>
              <span className="pb-2">Remediation</span>
              <span className="pb-2">Compliance</span>
            </div>
            <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
              <CodeBlock
                label="Proof of Concept"
                code={`curl -X POST https://api.acme.com/v2/login \\\n  -d "user_id=1 OR 1=1--"`}
              />
              <div className="rounded-lg border border-success/30 bg-success-soft p-3 text-left">
                <p className="flex items-center gap-1.5 text-xs font-semibold text-success">
                  <ShieldCheck className="size-3.5" /> Recommended Fix
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-text-secondary">
                  Use parameterized queries instead of string concatenation. Never build SQL from unsanitized user input.
                </p>
              </div>
            </div>
          </BrowserFrame>
        </div>
      </section>

      <MarketingFooter />
    </div>
  )
}

function MiniStat({ icon, label, value, tone = 'default' }: { icon: React.ReactNode; label: string; value: string; tone?: 'default' | 'critical' }) {
  return (
    <div className="rounded-lg border border-border bg-surface p-3 text-left">
      <div
        className={
          tone === 'critical'
            ? 'flex size-7 items-center justify-center rounded-md bg-critical-soft text-critical'
            : 'flex size-7 items-center justify-center rounded-md bg-accent-soft text-accent-text'
        }
      >
        {icon}
      </div>
      <p className="mt-2 text-[11px] text-text-muted">{label}</p>
      <p className="text-lg font-bold text-text">{value}</p>
    </div>
  )
}
