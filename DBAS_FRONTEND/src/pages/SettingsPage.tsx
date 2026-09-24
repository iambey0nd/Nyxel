import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { KeyRound, User } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { api, ApiError } from '../lib/api'
import { useAuth, useInvalidateAuth } from '../lib/auth'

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
      </div>
    </AppShell>
  )
}
