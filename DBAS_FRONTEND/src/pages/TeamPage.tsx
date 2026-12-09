import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, Trash2, UserPlus, Users } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input, Select } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Spinner } from '../components/ui/Misc'
import { api, ApiError } from '../lib/api'
import { useAuth } from '../lib/auth'
import { formatTimestamp } from '../lib/utils'
import type { Role } from '../lib/types'

const ROLE_OPTIONS = [
  { label: 'Viewer — read-only', value: 'viewer' },
  { label: 'Analyst — run scans, manage findings', value: 'analyst' },
  { label: 'Admin — full access + team management', value: 'admin' },
]

export function TeamPage() {
  const { user: currentUser } = useAuth()
  const queryClient = useQueryClient()
  const [inviteEmail, setInviteEmail] = useState('')
  const [inviteRole, setInviteRole] = useState<Role>('viewer')
  const [lastInviteLink, setLastInviteLink] = useState('')
  const [copied, setCopied] = useState(false)

  const { data: users, isLoading: loadingUsers } = useQuery({ queryKey: ['team-users'], queryFn: api.listUsers })
  const { data: invites, isLoading: loadingInvites } = useQuery({ queryKey: ['team-invites'], queryFn: api.listInvites })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['team-users'] })
    queryClient.invalidateQueries({ queryKey: ['team-invites'] })
  }

  const createInvite = useMutation({
    mutationFn: () => api.createInvite(inviteEmail, inviteRole),
    onSuccess: (invite) => {
      setLastInviteLink(`${window.location.origin}/accept-invite?token=${invite.token}`)
      setInviteEmail('')
      invalidate()
    },
  })

  const revokeInvite = useMutation({
    mutationFn: (id: string) => api.revokeInvite(id),
    onSuccess: invalidate,
  })

  const changeRole = useMutation({
    mutationFn: ({ id, role }: { id: string; role: Role }) => api.changeUserRole(id, role),
    onSuccess: invalidate,
  })

  const deactivate = useMutation({
    mutationFn: (id: string) => api.deactivateUser(id),
    onSuccess: invalidate,
  })

  function copyLink() {
    navigator.clipboard.writeText(lastInviteLink).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    })
  }

  return (
    <AppShell title="Team" subtitle="Manage who has access to Nyxel and what they can do">
      <div className="space-y-5 pb-10">
        <Card>
          <CardHeader title="Invite Someone" action={<UserPlus className="size-4 text-text-muted" />} />
          <CardBody className="space-y-3">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <Input
                label="Email"
                className="sm:flex-1"
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="teammate@company.com"
              />
              <Select
                label="Role"
                className="sm:w-64"
                options={ROLE_OPTIONS}
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value as Role)}
              />
              <Button
                disabled={!inviteEmail.trim()}
                loading={createInvite.isPending}
                onClick={() => createInvite.mutate()}
              >
                Send Invite
              </Button>
            </div>
            {createInvite.isError && (
              <p className="text-xs text-critical">
                {createInvite.error instanceof ApiError ? createInvite.error.message : 'Failed to create invite.'}
              </p>
            )}
            {lastInviteLink && (
              <div className="flex items-center gap-2 rounded-lg border border-accent/30 bg-accent-soft px-3 py-2">
                <p className="min-w-0 flex-1 truncate font-mono text-xs text-accent-text">{lastInviteLink}</p>
                <button
                  onClick={copyLink}
                  className="flex shrink-0 items-center gap-1 rounded px-2 py-1 text-xs font-medium text-accent-text hover:bg-accent/10"
                >
                  {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                  {copied ? 'Copied' : 'Copy link'}
                </button>
              </div>
            )}
            <p className="text-xs text-text-muted">
              If email is set up on the server, the invite was emailed too. You can also copy this link and send it yourself.
            </p>
          </CardBody>
        </Card>

        {!!invites?.length && (
          <Card>
            <CardHeader title="Pending Invites" subtitle={`${invites.length} outstanding`} />
            <CardBody className="space-y-2">
              {invites.map((inv) => (
                <div key={inv.id} className="flex items-center gap-3 rounded-lg border border-border px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm text-text">{inv.email}</p>
                    <p className="text-xs text-text-muted">
                      Invited by {inv.invited_by || 'unknown'} · expires {formatTimestamp(inv.expires_at)}
                    </p>
                  </div>
                  <Badge tone="muted">{inv.role}</Badge>
                  <button
                    onClick={() => revokeInvite.mutate(inv.id)}
                    className="rounded p-1.5 text-text-muted hover:bg-critical-soft hover:text-critical"
                    title="Revoke invite"
                  >
                    <Trash2 className="size-3.5" />
                  </button>
                </div>
              ))}
            </CardBody>
          </Card>
        )}

        <Card>
          <CardHeader title="Members" subtitle={`${users?.length ?? 0} account(s)`} action={<Users className="size-4 text-text-muted" />} />
          <CardBody className="p-0">
            {loadingUsers || loadingInvites ? (
              <div className="flex justify-center py-10">
                <Spinner className="size-5" />
              </div>
            ) : (
              <div className="divide-y divide-border">
                {users?.map((u) => (
                  <div key={u.id} className="flex items-center gap-3 px-5 py-3">
                    <div className="flex size-8 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-semibold text-accent-text">
                      {u.name.slice(0, 2).toUpperCase()}
                    </div>
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium text-text">
                        {u.name} {u.id === currentUser?.id && <span className="text-text-muted">(you)</span>}
                      </p>
                      <p className="truncate text-xs text-text-muted">{u.email}</p>
                    </div>
                    {!u.is_active && <Badge tone="muted">Deactivated</Badge>}
                    {u.id === currentUser?.id ? (
                      <Badge tone="accent">{u.role}</Badge>
                    ) : (
                      <select
                        value={u.role}
                        onChange={(e) => changeRole.mutate({ id: u.id, role: e.target.value as Role })}
                        className="h-8 rounded-md border border-border bg-surface px-2 text-xs text-text"
                      >
                        {ROLE_OPTIONS.map((r) => (
                          <option key={r.value} value={r.value}>
                            {r.value}
                          </option>
                        ))}
                      </select>
                    )}
                    {u.id !== currentUser?.id && u.is_active && (
                      <button
                        onClick={() => deactivate.mutate(u.id)}
                        className="rounded p-1.5 text-text-muted hover:bg-critical-soft hover:text-critical"
                        title="Deactivate"
                      >
                        <Trash2 className="size-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </CardBody>
        </Card>
      </div>
    </AppShell>
  )
}
