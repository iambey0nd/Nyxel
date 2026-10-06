import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Check, Github, KeyRound, User } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Spinner } from '../components/ui/Misc'
import { api, ApiError } from '../lib/api'
import { useAuth, useInvalidateAuth } from '../lib/auth'
import { formatTimestamp } from '../lib/utils'

function GithubCard() {
  const queryClient = useQueryClient()
  const [callbackNotice, setCallbackNotice] = useState<{ ok: boolean; text: string } | null>(null)

  const { data: status, isLoading } = useQuery({ queryKey: ['github-status'], queryFn: api.getGithubStatus })

  // Land here as a real browser redirect from /api/integrations/github/callback
  // (github=connected, or github=error&reason=...) -- read it once, show a
  // notice, then strip the query params so a refresh doesn't re-show it.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const github = params.get('github')
    if (!github) return
    if (github === 'connected') {
      setCallbackNotice({ ok: true, text: 'GitHub account connected.' })
      queryClient.invalidateQueries({ queryKey: ['github-status'] })
    } else if (github === 'error') {
      const reason = params.get('reason') || 'unknown_error'
      setCallbackNotice({ ok: false, text: `Couldn't connect GitHub (${reason}). Try again.` })
    }
    window.history.replaceState({}, '', window.location.pathname)
  }, [queryClient])

  const connect = useMutation({
    mutationFn: api.getGithubInstallUrl,
    onSuccess: (res) => {
      window.location.href = res.install_url
    },
  })

  const disconnect = useMutation({
    mutationFn: api.disconnectGithub,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['github-status'] }),
  })

  return (
    <Card>
      <CardHeader
        title="GitHub"
        subtitle="Install on specific repos to import them directly in Code Review"
        action={<Github className="size-4 text-text-muted" />}
      />
      <CardBody className="space-y-3">
        {callbackNotice && (
          <div
            className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${
              callbackNotice.ok ? 'border-success/30 bg-success-soft text-success' : 'border-critical/30 bg-critical-soft text-critical'
            }`}
          >
            {callbackNotice.ok ? <Check className="size-3.5 shrink-0" /> : <AlertTriangle className="size-3.5 shrink-0" />}
            {callbackNotice.text}
          </div>
        )}

        {isLoading ? (
          <div className="flex justify-center py-4">
            <Spinner className="size-5" />
          </div>
        ) : !status?.configured ? (
          <p className="text-xs text-text-muted">
            GitHub integration isn't configured on this server yet — an admin needs to register a GitHub App
            and set <span className="font-mono">GITHUB_APP_ID</span>/<span className="font-mono">GITHUB_APP_SLUG</span>/
            <span className="font-mono">GITHUB_APP_PRIVATE_KEY_PATH</span> (see <span className="font-mono">.env.example</span>).
          </p>
        ) : status.connected && status.connection ? (
          <>
            <div className="flex items-center justify-between rounded-lg border border-border px-3 py-2.5">
              <div className="flex items-center gap-2">
                <Github className="size-4 text-text-muted" />
                <div>
                  <p className="text-sm font-medium text-text">{status.connection.account_login}</p>
                  <p className="text-xs text-text-muted">
                    {status.connection.repository_selection === 'all' ? 'All repositories' : 'Selected repositories'} ·
                    Connected {formatTimestamp(status.connection.connected_at)}
                  </p>
                </div>
              </div>
              <Badge tone="success">Connected</Badge>
            </div>
            <div className="flex items-center gap-2">
              <Button size="sm" variant="secondary" loading={connect.isPending} onClick={() => connect.mutate()}>
                Change repository access
              </Button>
              <Button size="sm" variant="secondary" loading={disconnect.isPending} onClick={() => disconnect.mutate()}>
                Disconnect
              </Button>
            </div>
            <p className="text-xs text-text-muted">
              Disconnecting removes Nyxel's record of this connection but doesn't revoke access — uninstall the
              app from your GitHub account's Installed GitHub Apps settings to fully revoke it.
            </p>
          </>
        ) : (
          <>
            <Button size="sm" icon={<Github className="size-4" />} loading={connect.isPending} onClick={() => connect.mutate()}>
              Connect GitHub
            </Button>
            <p className="text-xs text-text-muted">
              You'll pick exactly which repositories to share on GitHub's own installation screen — Nyxel never
              gets broad account access.
            </p>
          </>
        )}
        {connect.isError && (
          <p className="text-xs text-critical">
            {connect.error instanceof ApiError ? connect.error.message : 'Failed to start GitHub connection.'}
          </p>
        )}
        {disconnect.isError && (
          <p className="text-xs text-critical">
            {disconnect.error instanceof ApiError ? disconnect.error.message : 'Failed to disconnect GitHub.'}
          </p>
        )}
      </CardBody>
    </Card>
  )
}

export function SettingsPage() {
  const { user } = useAuth()
  const invalidateAuth = useInvalidateAuth()
  const [name, setName] = useState(user?.name ?? '')
  const [nameSaved, setNameSaved] = useState(false)

  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [passwordSaved, setPasswordSaved] = useState(false)

  const updateProfile = useMutation({
    mutationFn: () => api.updateProfile(name.trim()),
    onSuccess: () => {
      invalidateAuth()
      setNameSaved(true)
      setTimeout(() => setNameSaved(false), 2000)
    },
  })

  const changePassword = useMutation({
    mutationFn: () => api.changePassword(currentPassword, newPassword),
    onSuccess: () => {
      setCurrentPassword('')
      setNewPassword('')
      setPasswordSaved(true)
      setTimeout(() => setPasswordSaved(false), 2000)
    },
  })

  if (!user) return null

  return (
    <AppShell title="Settings" subtitle="Manage your account">
      <div className="max-w-xl space-y-5 pb-10">
        <Card>
          <CardHeader title="Profile" action={<User className="size-4 text-text-muted" />} />
          <CardBody className="space-y-3">
            <Input label="Email" value={user.email} disabled />
            <Input label="Name" value={name} onChange={(e) => setName(e.target.value)} />
            <div className="flex items-center gap-2 text-xs text-text-muted">
              Role <Badge tone="accent">{user.role}</Badge>
            </div>
            {updateProfile.isError && (
              <p className="text-xs text-critical">
                {updateProfile.error instanceof ApiError ? updateProfile.error.message : 'Failed to update profile.'}
              </p>
            )}
            <div className="flex items-center gap-3 pt-1">
              <Button
                size="sm"
                disabled={!name.trim() || name.trim() === user.name}
                loading={updateProfile.isPending}
                onClick={() => updateProfile.mutate()}
              >
                Save
              </Button>
              {nameSaved && <span className="text-xs text-success">Saved.</span>}
            </div>
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Change Password" action={<KeyRound className="size-4 text-text-muted" />} />
          <CardBody className="space-y-3">
            <Input
              label="Current Password"
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoComplete="current-password"
            />
            <Input
              label="New Password"
              type="password"
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              autoComplete="new-password"
            />
            {changePassword.isError && (
              <p className="text-xs text-critical">
                {changePassword.error instanceof ApiError ? changePassword.error.message : 'Failed to change password.'}
              </p>
            )}
            <div className="flex items-center gap-3 pt-1">
              <Button
                size="sm"
                disabled={currentPassword.length === 0 || newPassword.length < 8}
                loading={changePassword.isPending}
                onClick={() => changePassword.mutate()}
              >
                Update Password
              </Button>
              {passwordSaved && <span className="text-xs text-success">Password changed.</span>}
            </div>
          </CardBody>
        </Card>

        <GithubCard />
      </div>
    </AppShell>
  )
}
