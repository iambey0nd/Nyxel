import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDown, Globe, Plus, ShieldCheck, ShieldQuestion, Trash2 } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { CodeBlock } from '../components/ui/CodeBlock'
import { api, ApiError } from '../lib/api'
import { useAuth } from '../lib/auth'
import { cn } from '../lib/utils'
import { formatTimestamp, hostnameOf } from '../lib/utils'
import type { DomainEntry, DomainVerificationMethod } from '../lib/types'

const METHODS: { key: DomainVerificationMethod; label: string; blurb: string }[] = [
  { key: 'dns', label: 'DNS TXT record', blurb: "Add a TXT record on your domain's DNS zone." },
  { key: 'file', label: 'Well-known file', blurb: 'Upload a file to a fixed path on your web server.' },
  { key: 'meta', label: 'Meta tag', blurb: "Add a tag to your homepage's <head>." },
]

function VerificationPanel({ domain }: { domain: DomainEntry }) {
  const queryClient = useQueryClient()
  const [lastResult, setLastResult] = useState<{ method: DomainVerificationMethod; message: string; ok: boolean } | null>(null)

  const verify = useMutation({
    mutationFn: (method: DomainVerificationMethod) => api.verifyDomain(domain.id, method),
    onSuccess: (res, method) => {
      setLastResult({ method, message: res.message, ok: res.check_passed })
      queryClient.invalidateQueries({ queryKey: ['domains'] })
    },
  })

  return (
    <div className="space-y-4 border-t border-border px-4 py-4">
      <p className="text-xs text-text-muted">
        Prove you control <span className="font-mono text-text">{domain.hostname}</span> using ANY ONE of the
        methods below — you only need to complete one, not all three.
      </p>
      {METHODS.map((m) => {
        const value =
          m.key === 'dns'
            ? `dbas-domain-verify=${domain.verification_token}`
            : m.key === 'file'
              ? `dbas-domain-verify=${domain.verification_token}`
              : `<meta name="dbas-verification" content="${domain.verification_token}">`
        return (
          <div key={m.key} className="rounded-lg border border-border p-3">
            <p className="text-sm font-medium text-text">{m.label}</p>
            <p className="mb-2 text-xs text-text-muted">
              {m.blurb}
              {m.key === 'dns' && ' Record type TXT, name @ (root), value below.'}
              {m.key === 'file' && (
                <>
                  {' '}
                  Publish it at{' '}
                  <span className="font-mono text-text-secondary">
                    https://{domain.hostname}/.well-known/dbas-verification.txt
                  </span>
                  , content below.
                </>
              )}
            </p>
            <CodeBlock code={value} label={m.key === 'meta' ? 'html' : 'value'} />
            <div className="mt-2 flex items-center gap-2">
              <Button size="sm" variant="secondary" loading={verify.isPending} onClick={() => verify.mutate(m.key)}>
                Check verification
              </Button>
              {lastResult?.method === m.key && (
                <p className={cn('text-xs', lastResult.ok ? 'text-success' : 'text-text-muted')}>{lastResult.message}</p>
              )}
            </div>
          </div>
        )
      })}
    </div>
  )
}

export function DomainsPage() {
  const navigate = useNavigate()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const [hostname, setHostname] = useState('')
  const [expanded, setExpanded] = useState<string | null>(null)

  const { data: domains, isLoading } = useQuery({ queryKey: ['domains'], queryFn: api.listDomains })
  const { data: history } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })

  const scanCounts = useMemo(() => {
    const counts = new Map<string, number>()
    for (const entry of history ?? []) {
      const host = hostnameOf(entry.target)
      counts.set(host, (counts.get(host) ?? 0) + 1)
    }
    return counts
  }, [history])

  const register = useMutation({
    mutationFn: (h: string) => api.registerDomain(h),
    onSuccess: (domain) => {
      setHostname('')
      setExpanded(domain.id)
      queryClient.invalidateQueries({ queryKey: ['domains'] })
    },
  })

  const remove = useMutation({
    mutationFn: (id: string) => api.deleteDomain(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['domains'] }),
  })

  const canManage = user?.role === 'admin' || user?.role === 'analyst'

  return (
    <AppShell
      title="Domains"
      subtitle="Register and verify ownership before a domain can be scanned — see any target's proof under it"
    >
      {canManage && (
        <Card className="mb-5">
          <CardHeader title="Register a domain" subtitle="Public, internet-facing hostnames only — not IPs or internal/local addresses" />
          <CardBody>
            <div className="flex items-end gap-2">
              <div className="flex-1">
                <Input
                  label="Hostname"
                  placeholder="example.com"
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && hostname.trim()) register.mutate(hostname.trim())
                  }}
                />
              </div>
              <Button
                icon={<Plus className="size-4" />}
                disabled={!hostname.trim()}
                loading={register.isPending}
                onClick={() => register.mutate(hostname.trim())}
              >
                Register
              </Button>
            </div>
            {register.isError && (
              <p className="mt-2 text-xs text-critical">
                {register.error instanceof ApiError ? register.error.message : 'Failed to register domain.'}
              </p>
            )}
          </CardBody>
        </Card>
      )}

      <Card className="mb-10">
        <CardBody className="p-0">
          {isLoading ? (
            <div className="flex justify-center py-16">
              <Spinner className="size-6" />
            </div>
          ) : !domains || domains.length === 0 ? (
            <EmptyState
              icon={<Globe className="size-8" />}
              title="No domains registered yet"
              description="Register a domain above to prove ownership before scanning it, or check past scan targets in Pentests."
            />
          ) : (
            <div className="divide-y divide-border">
              {domains.map((d) => {
                const isOpen = expanded === d.id
                const count = scanCounts.get(d.hostname) ?? 0
                return (
                  <div key={d.id}>
                    <div className="flex w-full items-center gap-4 px-5 py-3.5 text-left transition-colors hover:bg-surface-alt">
                      <button
                        className="flex flex-1 items-center gap-4 text-left"
                        onClick={() => setExpanded(isOpen ? null : d.id)}
                      >
                        <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-surface-alt text-text-muted">
                          <Globe className="size-3.5" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-sm font-medium text-text">{d.hostname}</p>
                          <p className="text-xs text-text-muted">
                            {d.verified
                              ? `Verified via ${d.verification_method} · ${formatTimestamp(d.verified_at!)}`
                              : `Registered ${formatTimestamp(d.created_at)}`}
                          </p>
                        </div>
                        {d.verified ? (
                          <Badge tone="success">
                            <ShieldCheck className="size-3" /> Verified
                          </Badge>
                        ) : (
                          <Badge tone="neutral">
                            <ShieldQuestion className="size-3" /> Unverified
                          </Badge>
                        )}
                        {count > 0 && (
                          <p className="w-24 shrink-0 text-right text-xs text-text-secondary">{count} pentest(s)</p>
                        )}
                        <ChevronDown className={cn('size-4 shrink-0 text-text-muted transition-transform', isOpen && 'rotate-180')} />
                      </button>
                      {user?.role === 'admin' && (
                        <button
                          onClick={() => remove.mutate(d.id)}
                          className="shrink-0 rounded p-1.5 text-text-muted hover:bg-surface-alt hover:text-critical"
                          title="Remove domain"
                        >
                          <Trash2 className="size-3.5" />
                        </button>
                      )}
                    </div>
                    {isOpen && !d.verified && <VerificationPanel domain={d} />}
                    {isOpen && d.verified && (
                      <div className="border-t border-border px-5 py-3">
                        <Button size="sm" variant="secondary" onClick={() => navigate('/scan/new/web')}>
                          Start a pentest against this domain
                        </Button>
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </CardBody>
      </Card>

      <ScanHeaderCard />
    </AppShell>
  )
}

/** The X-Nyxel-Scan header: how a customer lets scans past their CDN's bot
 * protection without turning the protection off. */
function ScanHeaderCard() {
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const { data: header } = useQuery({ queryKey: ['scan-header'], queryFn: api.getScanHeader })
  const rotate = useMutation({
    mutationFn: api.rotateScanHeader,
    onSuccess: (h) => queryClient.setQueryData(['scan-header'], h),
  })
  const [open, setOpen] = useState<'vercel' | 'cloudflare' | null>(null)

  return (
    <Card className="mb-10">
      <CardHeader
        title="Scanner allowlist header"
        subtitle="Let scans through bot protection (Vercel, Cloudflare) without switching it off"
        action={<ShieldCheck className="size-4 text-text-muted" />}
      />
      <CardBody className="space-y-4">
        <p className="text-sm text-text-secondary">
          Bot protection blocks automated scanners, so a scan behind it tests almost nothing. Every web scan from this
          workspace sends the header below to your own domain (never to other sites). Add a firewall rule that trusts it.
        </p>
        {header ? (
          <CodeBlock label="request header" code={`${header.name}: ${header.value}`} />
        ) : (
          <Spinner />
        )}
        <p className="text-xs text-text-muted">
          Treat the value like a password: anyone who has it can get past the rule. Rotate it if it leaks, then update
          the rule.
          {user?.role === 'admin' && (
            <>
              {' '}
              <button
                type="button"
                className="font-medium text-accent hover:underline disabled:opacity-50"
                disabled={rotate.isPending}
                onClick={() => {
                  if (window.confirm('Generate a new value? Scans stop sending the old one, so update your firewall rule.'))
                    rotate.mutate()
                }}
              >
                Rotate value
              </button>
            </>
          )}
        </p>

        {(['vercel', 'cloudflare'] as const).map((p) => (
          <div key={p} className="overflow-hidden rounded-lg border border-border">
            <button
              type="button"
              onClick={() => setOpen(open === p ? null : p)}
              className="flex w-full items-center justify-between px-3 py-2.5 text-left text-sm font-medium text-text hover:bg-surface-alt"
              aria-expanded={open === p}
            >
              {p === 'vercel' ? 'Set it up on Vercel' : 'Set it up on Cloudflare'}
              <ChevronDown className={cn('size-4 text-text-muted transition-transform', open === p && 'rotate-180')} />
            </button>
            {open === p && p === 'vercel' && (
              <ol className="list-decimal space-y-1.5 border-t border-border px-8 py-3 text-xs leading-relaxed text-text-secondary">
                <li>Open your project in Vercel, then Firewall, then Configure, and add a custom rule.</li>
                <li>
                  If <strong>Request Header</strong> <code>{header?.name ?? 'X-Nyxel-Scan'}</code> <strong>equals</strong> the
                  value above, then <strong>Bypass</strong>. Save and publish.
                </li>
                <li>
                  Bypass rules let matching traffic skip Vercel’s bot protection ruleset. They don’t lift Attack Challenge
                  Mode or system-level DDoS mitigations, so leave Attack Challenge Mode off while you scan.
                </li>
                <li>
                  Scanning a protected preview deployment? Add Vercel’s <code>x-vercel-protection-bypass</code> header under
                  Advanced options on the New Scan page.
                </li>
              </ol>
            )}
            {open === p && p === 'cloudflare' && (
              <ol className="list-decimal space-y-1.5 border-t border-border px-8 py-3 text-xs leading-relaxed text-text-secondary">
                <li>In your zone, go to Security, then WAF, then Custom rules, and create a rule.</li>
                <li>
                  Match when header <code>{header?.name ?? 'X-Nyxel-Scan'}</code> equals the value above. Choose the{' '}
                  <strong>Skip</strong> action and select Super Bot Fight Mode (and any managed rules that block the scan).
                </li>
                <li>
                  The free plan’s Bot Fight Mode can’t be skipped by any rule. Turn it off while you scan, or allow the
                  scanner’s IP address with an IP Access rule.
                </li>
              </ol>
            )}
          </div>
        ))}
      </CardBody>
    </Card>
  )
}
