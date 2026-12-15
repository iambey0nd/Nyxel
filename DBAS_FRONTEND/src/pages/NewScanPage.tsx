import { useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ChevronDown, ExternalLink, FileCode2, Globe, KeyRound, Layers, ShieldAlert, ShieldCheck, Sparkles } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input, Textarea } from '../components/ui/Input'
import { Checkbox } from '../components/ui/Misc'
import { AuthorizationCard, type AuthMode } from '../components/scan/AuthorizationCard'
import { AIValidationToggle, resolvePreferredProvider } from '../components/scan/AIValidationToggle'
import { cn, hostnameOf, isPublicHostname } from '../lib/utils'
import { api, ApiError } from '../lib/api'
import { DAST_MODULE_GROUPS, type ScanDepthId, type ScanStartRequest } from '../lib/types'

// A pentest is only meaningful if it probes every class of exposure, so
// every scan runs the full module battery -- there is no per-module opt
// out. This list is sent as-is on submit; the modules section below is a
// read-only catalogue that explains what each stage does.
const ALL_MODULES = DAST_MODULE_GROUPS.flatMap((g) => g.modules.map((m) => m.name))
const DEPTH_ORDER: ScanDepthId[] = ['quick', 'standard', 'deep']

export function NewScanPage() {
  const navigate = useNavigate()
  const location = useLocation()

  const [target, setTarget] = useState(() => (location.state as { target?: string } | null)?.target ?? '')
  const [expandedModule, setExpandedModule] = useState<string | null>(null)
  const [authMode, setAuthMode] = useState<AuthMode>('self')
  const [confirmAuthorized, setConfirmAuthorized] = useState('')
  const [authorizationPath, setAuthorizationPath] = useState('')
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [llmValidate, setLlmValidate] = useState(false)
  const { data: llmStatus } = useQuery({ queryKey: ['llm-status'], queryFn: api.getLlmStatus })

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [protectedUrl, setProtectedUrl] = useState('')
  const [logoutUrl, setLogoutUrl] = useState('')
  const [sessionCookie, setSessionCookie] = useState('')
  const [secondarySessionCookie, setSecondarySessionCookie] = useState('')
  const [jwtToken, setJwtToken] = useState('')
  const [jwtCookieName, setJwtCookieName] = useState('')
  const [ssrfCallbackUrl, setSsrfCallbackUrl] = useState('')
  const [useScanHeader, setUseScanHeader] = useState(true)
  const [customHeaders, setCustomHeaders] = useState('')
  // "Name: value" per line -> { Name: value }; the server validates names/values.
  const parsedHeaders = Object.fromEntries(
    customHeaders
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.includes(':'))
      .map((line) => [line.slice(0, line.indexOf(':')).trim(), line.slice(line.indexOf(':') + 1).trim()]),
  )
  const [depth, setDepth] = useState<ScanDepthId>('standard')
  const { data: depths } = useQuery({ queryKey: ['scan-depths'], queryFn: api.getScanDepths, staleTime: Infinity })
  // Until the presets load, fall back to the full list rather than an empty one.
  const selectedModules = depths?.[depth]?.modules ?? ALL_MODULES
  const [apiSpec, setApiSpec] = useState<{ spec_id: string; filename: string; title: string | null; endpoint_count: number } | null>(null)
  const specUpload = useMutation({ mutationFn: api.uploadApiSpec, onSuccess: setApiSpec })

  const startScan = useMutation({
    mutationFn: (req: ScanStartRequest) => api.startScan(req),
    onSuccess: (res) => navigate(`/scan/${res.scan_id}`),
  })

  // A public hostname (a real domain, not an IP/localhost/internal
  // address) has technical ownership proof available and Nyxel requires it
  // instead of a free-text claim — see DomainsPage and server.py's
  // /api/scan/start. This is UI-only routing between the two authorization
  // flows; the backend re-checks independently and can't be bypassed by
  // the client believing the wrong one applies.
  const targetHost = hostnameOf(target.trim())
  const isDomainTarget = target.trim().length > 0 && isPublicHostname(targetHost)
  const { data: domains } = useQuery({ queryKey: ['domains'], queryFn: api.listDomains, enabled: isDomainTarget })
  const matchedDomain = domains?.find((d) => d.hostname === targetHost)
  const { data: labTargets } = useQuery({ queryKey: ['lab-targets'], queryFn: api.getLabTargets, enabled: isDomainTarget })
  const isLabTarget = !!labTargets?.hosts.includes(targetHost)
  const domainVerified = !!matchedDomain?.verified || isLabTarget

  const authorizationGiven = isDomainTarget
    ? domainVerified
    : (authMode === 'self' && confirmAuthorized.trim().length > 0) ||
      (authMode === 'file' && authorizationPath.trim().length > 0)
  const canSubmit = target.trim().length > 0 && authorizationGiven && !startScan.isPending

  function handleSubmit() {
    if (!canSubmit) return
    startScan.mutate({
      target: target.trim(),
      modules: selectedModules,
      scan_depth: depths ? depth : undefined,
      username: username || undefined,
      password: password || undefined,
      protected_url: protectedUrl || undefined,
      logout_url: logoutUrl || undefined,
      session_cookie: sessionCookie || undefined,
      secondary_session_cookie: secondarySessionCookie || undefined,
      jwt_token: jwtToken || undefined,
      jwt_cookie_name: jwtCookieName || undefined,
      ssrf_callback_url: ssrfCallbackUrl || undefined,
      confirm_authorized: !isDomainTarget && authMode === 'self' ? confirmAuthorized.trim() : undefined,
      authorization_path: !isDomainTarget && authMode === 'file' ? authorizationPath.trim() : undefined,
      llm_validate: llmValidate,
      llm_provider: resolvePreferredProvider(llmStatus),
      openapi_spec_id: apiSpec?.spec_id,
      use_scan_header: useScanHeader,
      extra_headers: parsedHeaders,
    })
  }

  return (
    <AppShell title="New Scan" subtitle="Configure and launch a security assessment">
      <div className="space-y-5 pb-10">
        {/* Target */}
        <Card>
          <CardHeader
            title="Target"
            subtitle="The application or host to assess"
            action={<Globe className="size-4 text-text-muted" />}
          />
          <CardBody>
            <Input
              placeholder="https://staging.example.com/"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            />
            <div className="mt-4 space-y-1.5">
              <p className="text-sm font-medium text-text">
                API specification <span className="font-normal text-text-muted">(optional)</span>
              </p>
              <p className="text-xs text-text-muted">
                Upload an OpenAPI or Swagger file (JSON or YAML) and every documented endpoint is tested, not just the
                ones the crawler finds.
              </p>
              {apiSpec ? (
                <div className="flex flex-wrap items-center gap-2 text-sm text-text-secondary">
                  <FileCode2 className="size-4 text-accent" />
                  <span className="min-w-0 break-all">
                    {apiSpec.title || apiSpec.filename} · {apiSpec.endpoint_count} endpoint
                    {apiSpec.endpoint_count === 1 ? '' : 's'}
                  </span>
                  <button type="button" className="text-xs font-medium text-accent hover:underline" onClick={() => setApiSpec(null)}>
                    Remove
                  </button>
                </div>
              ) : (
                <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-dashed border-border px-3 py-2 text-sm text-text-secondary hover:border-border-strong">
                  <FileCode2 className="size-4" />
                  {specUpload.isPending ? 'Uploading…' : 'Choose spec file'}
                  <input
                    type="file"
                    accept=".json,.yaml,.yml"
                    className="hidden"
                    onChange={(e) => {
                      const f = e.target.files?.[0]
                      if (f) specUpload.mutate(f)
                      e.target.value = ''
                    }}
                  />
                </label>
              )}
              {specUpload.isError && (
                <p className="text-xs text-critical">
                  {specUpload.error instanceof ApiError ? specUpload.error.message : 'Upload failed.'}
                </p>
              )}
            </div>
          </CardBody>
        </Card>

        {/* Authorization */}
        {isDomainTarget ? (
          <Card className={cn(!domainVerified && 'border-accent/40')}>
            <CardHeader
              title="Domain Ownership"
              subtitle="Required — public domains must be verified before they can be scanned"
              action={domainVerified ? <ShieldCheck className="size-4 text-success" /> : <ShieldAlert className="size-4 text-accent" />}
            />
            <CardBody>
              {domainVerified ? (
                isLabTarget && !matchedDomain?.verified ? (
                <p className="text-sm text-text">
                  <span className="font-mono text-text-secondary">{targetHost}</span> is a lab target listed by the server
                  operator, so admins can scan it without verifying ownership.
                </p>
                ) : (
                <p className="text-sm text-text">
                  <span className="font-mono text-text-secondary">{targetHost}</span> is verified
                  {matchedDomain?.verification_method ? ` via ${matchedDomain.verification_method}` : ''} — authorization
                  is satisfied automatically for this target.
                </p>
                )
              ) : (
                <div className="space-y-2">
                  <p className="text-sm text-text">
                    <span className="font-mono text-text-secondary">{targetHost}</span> is not a verified domain yet.
                    {matchedDomain
                      ? ' It’s registered but ownership hasn’t been proven — finish verification to continue.'
                      : ' Register it and prove ownership (DNS TXT record, a well-known file, or a meta tag) to continue.'}
                  </p>
                  <Button size="sm" variant="secondary" icon={<ExternalLink className="size-3.5" />} onClick={() => navigate('/domains')}>
                    {matchedDomain ? 'Finish verification' : 'Register this domain'}
                  </Button>
                </div>
              )}
            </CardBody>
          </Card>
        ) : (
          <AuthorizationCard
            authMode={authMode}
            setAuthMode={setAuthMode}
            confirmAuthorized={confirmAuthorized}
            setConfirmAuthorized={setConfirmAuthorized}
            authorizationPath={authorizationPath}
            setAuthorizationPath={setAuthorizationPath}
            authorizationGiven={authorizationGiven}
          />
        )}

        {/* Depth + modules */}
        <Card>
          <CardHeader
            title="Scan depth"
            subtitle={`${selectedModules.length} of ${ALL_MODULES.length} modules run at this depth — click any to see what it does`}
            action={<ShieldCheck className="size-4 text-accent" />}
          />
          <CardBody className="space-y-4">
            {depths && (
              <div className="grid gap-2 sm:grid-cols-3">
                {DEPTH_ORDER.map((id) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setDepth(id)}
                    aria-pressed={depth === id}
                    className={cn(
                      'rounded-lg border px-3 py-2.5 text-left transition-colors',
                      depth === id ? 'border-accent bg-accent-soft' : 'border-border hover:bg-surface-alt',
                    )}
                  >
                    <span className="flex items-center justify-between text-sm font-semibold text-text">
                      {depths[id].label}
                      <span className="text-xs font-normal text-text-muted">{depths[id].modules.length} modules</span>
                    </span>
                    <span className="mt-1 block text-xs leading-relaxed text-text-muted">{depths[id].description}</span>
                  </button>
                ))}
              </div>
            )}
            <div className="flex items-start gap-2 rounded-lg border border-accent/20 bg-accent-soft px-3 py-2.5 text-xs text-text-muted">
              <Sparkles className="mt-0.5 size-3.5 shrink-0 text-accent-text" />
              <span>
                In intelligent mode a module is also skipped automatically when the target has no surface for it
                (e.g. no forms means no SQL injection to test).
              </span>
            </div>
            {DAST_MODULE_GROUPS.map((group) => (
              <div key={group.label}>
                <p className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-text-muted">
                  <Layers className="size-3.5" />
                  {group.label}
                </p>
                <div className="space-y-1.5">
                  {group.modules.map((m) => {
                    const isOpen = expandedModule === m.name
                    const included = selectedModules.includes(m.name)
                    return (
                      <div
                        key={m.name}
                        className={cn('overflow-hidden rounded-lg border border-border bg-bg', !included && 'opacity-45')}
                      >
                        <button
                          className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left transition-colors hover:bg-surface-alt"
                          onClick={() => setExpandedModule(isOpen ? null : m.name)}
                          aria-expanded={isOpen}
                        >
                          <span className="text-sm font-medium text-text">
                            {m.name}
                            {!included && <span className="ml-2 text-xs font-normal text-text-muted">not at this depth</span>}
                          </span>
                          <ChevronDown
                            className={cn('size-4 shrink-0 text-text-muted transition-transform', isOpen && 'rotate-180')}
                          />
                        </button>
                        {isOpen && (
                          <p className="border-t border-border px-3 py-2.5 text-xs leading-relaxed text-text-muted">
                            {m.description}
                          </p>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>
            ))}
          </CardBody>
        </Card>

        <AIValidationToggle enabled={llmValidate} setEnabled={setLlmValidate} />

        {/* Advanced */}
        <Card>
          <button
            className="flex w-full items-center justify-between px-5 py-4"
            onClick={() => setShowAdvanced((v) => !v)}
          >
            <div className="flex items-center gap-2">
              <KeyRound className="size-4 text-text-muted" />
              <span className="text-sm font-semibold text-text">Advanced: Auth &amp; Session Inputs</span>
            </div>
            <ChevronDown className={cn('size-4 text-text-muted transition-transform', showAdvanced && 'rotate-180')} />
          </button>
          {showAdvanced && (
            <CardBody className="grid grid-cols-1 gap-4 border-t border-border pt-4 sm:grid-cols-2">
              <Input label="Test Username" value={username} onChange={(e) => setUsername(e.target.value)} />
              <Input
                label="Test Password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <Input
                label="Protected URL"
                hint="post-auth page for token checks"
                value={protectedUrl}
                onChange={(e) => setProtectedUrl(e.target.value)}
              />
              <Input
                label="Logout URL"
                hint="for token replay checks"
                value={logoutUrl}
                onChange={(e) => setLogoutUrl(e.target.value)}
              />
              <Input
                label="Session Cookie"
                hint="e.g. session=abc123"
                value={sessionCookie}
                onChange={(e) => setSessionCookie(e.target.value)}
              />
              <Input
                label="Secondary Session Cookie"
                hint="second account, for IDOR cross-session testing"
                value={secondarySessionCookie}
                onChange={(e) => setSecondarySessionCookie(e.target.value)}
              />
              <Input
                label="JWT Token"
                hint="tested for weak secrets, alg=none, kid abuse"
                value={jwtToken}
                onChange={(e) => setJwtToken(e.target.value)}
              />
              <Input
                label="JWT Cookie Name"
                hint="if JWT is sent as a cookie, not a Bearer header"
                value={jwtCookieName}
                onChange={(e) => setJwtCookieName(e.target.value)}
              />
              <Input
                label="SSRF Callback URL"
                hint="a Collaborator/interactsh URL you control"
                className="sm:col-span-2"
                value={ssrfCallbackUrl}
                onChange={(e) => setSsrfCallbackUrl(e.target.value)}
              />
              <div className="sm:col-span-2">
                <Checkbox
                  checked={useScanHeader}
                  onChange={setUseScanHeader}
                  label="Send the scanner allowlist header"
                  description="Lets the scan past bot protection that has a rule trusting it. Set it up on the Domains page."
                />
              </div>
              <Textarea
                label="Custom headers"
                hint="one per line, Name: value (max 5)"
                className="sm:col-span-2"
                rows={2}
                placeholder="x-vercel-protection-bypass: your-bypass-secret"
                value={customHeaders}
                onChange={(e) => setCustomHeaders(e.target.value)}
              />
            </CardBody>
          )}
        </Card>

        {startScan.isError && (
          <div className="rounded-lg border border-critical/30 bg-critical-soft px-4 py-3 text-sm text-critical">
            {startScan.error instanceof ApiError ? startScan.error.message : 'Failed to start scan.'}
          </div>
        )}

        <div className="flex items-center justify-between rounded-xl border border-border bg-surface px-5 py-4">
          <p className="text-xs text-text-muted">
            {!authorizationGiven
              ? 'Authorization is required before a scan can launch.'
              : `Ready for a ${depths?.[depth]?.label.toLowerCase() ?? ''} scan of ${target || 'target'} with ${selectedModules.length} modules.`}
          </p>
          <Button size="lg" icon={<Sparkles className="size-4" />} disabled={!canSubmit} loading={startScan.isPending} onClick={handleSubmit}>
            Launch Scan
          </Button>
        </div>
      </div>
    </AppShell>
  )
}
