import { useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import { ChevronDown, Globe, KeyRound, Layers, Sparkles } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Checkbox } from '../components/ui/Misc'
import { AuthorizationCard, type AuthMode } from '../components/scan/AuthorizationCard'
import { cn } from '../lib/utils'
import { api, ApiError } from '../lib/api'
import { DAST_MODULE_GROUPS, type ScanStartRequest } from '../lib/types'

const ALL_MODULES = DAST_MODULE_GROUPS.flatMap((g) => g.modules)

export function NewScanPage() {
  const navigate = useNavigate()
  const location = useLocation()

  const [target, setTarget] = useState(() => (location.state as { target?: string } | null)?.target ?? '')
  const [selectedModules, setSelectedModules] = useState<Set<string>>(new Set(ALL_MODULES))
  const [authMode, setAuthMode] = useState<AuthMode>('self')
  const [confirmAuthorized, setConfirmAuthorized] = useState('')
  const [authorizationPath, setAuthorizationPath] = useState('')
  const [showAdvanced, setShowAdvanced] = useState(false)

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [protectedUrl, setProtectedUrl] = useState('')
  const [logoutUrl, setLogoutUrl] = useState('')
  const [sessionCookie, setSessionCookie] = useState('')
  const [secondarySessionCookie, setSecondarySessionCookie] = useState('')
  const [jwtToken, setJwtToken] = useState('')
  const [jwtCookieName, setJwtCookieName] = useState('')
  const [ssrfCallbackUrl, setSsrfCallbackUrl] = useState('')

  const startScan = useMutation({
    mutationFn: (req: ScanStartRequest) => api.startScan(req),
    onSuccess: (res) => navigate(`/scan/${res.scan_id}`),
  })

  const authorizationGiven =
    (authMode === 'self' && confirmAuthorized.trim().length > 0) ||
    (authMode === 'file' && authorizationPath.trim().length > 0)
  const canSubmit = target.trim().length > 0 && authorizationGiven && !startScan.isPending

  function toggleModule(name: string, checked: boolean) {
    setSelectedModules((prev) => {
      const next = new Set(prev)
      checked ? next.add(name) : next.delete(name)
      return next
    })
  }

  function handleSubmit() {
    if (!canSubmit) return
    startScan.mutate({
      target: target.trim(),
      modules: Array.from(selectedModules),
      username: username || undefined,
      password: password || undefined,
      protected_url: protectedUrl || undefined,
      logout_url: logoutUrl || undefined,
      session_cookie: sessionCookie || undefined,
      secondary_session_cookie: secondarySessionCookie || undefined,
      jwt_token: jwtToken || undefined,
      jwt_cookie_name: jwtCookieName || undefined,
      ssrf_callback_url: ssrfCallbackUrl || undefined,
      confirm_authorized: authMode === 'self' ? confirmAuthorized.trim() : undefined,
      authorization_path: authMode === 'file' ? authorizationPath.trim() : undefined,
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
          </CardBody>
        </Card>

        {/* Authorization */}
        <AuthorizationCard
          authMode={authMode}
          setAuthMode={setAuthMode}
          confirmAuthorized={confirmAuthorized}
          setConfirmAuthorized={setConfirmAuthorized}
          authorizationPath={authorizationPath}
          setAuthorizationPath={setAuthorizationPath}
          authorizationGiven={authorizationGiven}
        />

        {/* Modules */}
        <Card>
          <CardHeader
            title="Modules"
            subtitle={`${selectedModules.size} of ${ALL_MODULES.length} selected`}
            action={
              <div className="flex gap-1.5">
                <button
                  className="text-xs font-medium text-accent hover:underline"
                  onClick={() => setSelectedModules(new Set(ALL_MODULES))}
                >
                  All
                </button>
                <span className="text-xs text-text-muted">/</span>
                <button
                  className="text-xs font-medium text-accent hover:underline"
                  onClick={() => setSelectedModules(new Set())}
                >
                  None
                </button>
              </div>
            }
          />
          <CardBody className="space-y-4">
            {DAST_MODULE_GROUPS.map((group) => (
              <div key={group.label}>
                <p className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-text-muted">
                  <Layers className="size-3.5" />
                  {group.label}
                </p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {group.modules.map((m) => (
                    <Checkbox
                      key={m}
                      label={m}
                      checked={selectedModules.has(m)}
                      onChange={(v) => toggleModule(m, v)}
                    />
                  ))}
                </div>
              </div>
            ))}
          </CardBody>
        </Card>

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
              : `Ready to scan ${target || 'target'} with ${selectedModules.size} module(s).`}
          </p>
          <Button size="lg" icon={<Sparkles className="size-4" />} disabled={!canSubmit} loading={startScan.isPending} onClick={handleSubmit}>
            Launch Scan
          </Button>
        </div>
      </div>
    </AppShell>
  )
}
