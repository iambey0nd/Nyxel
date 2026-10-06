import { useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ShieldCheck, UserPlus } from 'lucide-react'
import { Card, CardBody } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Spinner } from '../components/ui/Misc'
import { api, ApiError } from '../lib/api'
import { useInvalidateAuth } from '../lib/auth'

export function AcceptInvitePage() {
  const [params] = useSearchParams()
  const token = params.get('token') || ''
  const navigate = useNavigate()
  const invalidateAuth = useInvalidateAuth()

  const { data: invite, isLoading, isError } = useQuery({
    queryKey: ['invite', token],
    queryFn: () => api.getInvite(token),
    enabled: !!token,
    retry: false,
  })

  const [name, setName] = useState('')
  const [password, setPassword] = useState('')

  const submit = useMutation({
    mutationFn: () => api.register(invite!.email, name, password, token),
    onSuccess: () => {
      invalidateAuth()
      navigate('/dashboard')
    },
  })

  return (
    <div className="flex min-h-screen items-center justify-center bg-bg px-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex flex-col items-center gap-2">
          <div className="flex size-11 items-center justify-center rounded-xl bg-accent text-white shadow-sm">
            <ShieldCheck className="size-5.5" strokeWidth={2.5} />
          </div>
          <p className="text-lg font-bold text-text">Nyxel</p>
        </div>

        <Card>
          <CardBody className="space-y-4 pt-6">
            {!token || isError ? (
              <p className="text-sm text-critical">This invite link is invalid, expired, or already used.</p>
            ) : isLoading ? (
              <div className="flex justify-center py-4">
                <Spinner className="size-5" />
              </div>
            ) : (
              <>
                <div>
                  <h1 className="flex items-center gap-2 text-base font-semibold text-text">
                    <UserPlus className="size-4 text-accent" />
                    Join Nyxel
                  </h1>
                  <p className="mt-1 text-xs text-text-muted">
                    Invited as <span className="font-medium text-text">{invite?.email}</span>{' '}
                    <Badge tone="accent">{invite?.role}</Badge>
                  </p>
                </div>

                <form
                  className="space-y-3"
                  onSubmit={(e) => {
                    e.preventDefault()
                    submit.mutate()
                  }}
                >
                  <Input label="Your Name" value={name} onChange={(e) => setName(e.target.value)} required />
                  <Input
                    label="Choose a Password"
                    type="password"
                    minLength={8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    autoComplete="new-password"
                  />

                  {submit.isError && (
                    <p className="rounded-md bg-critical-soft px-3 py-2 text-xs text-critical">
                      {submit.error instanceof ApiError ? submit.error.message : 'Something went wrong.'}
                    </p>
                  )}

                  <Button type="submit" className="w-full" loading={submit.isPending}>
                    Create Account
                  </Button>
                </form>
              </>
            )}
          </CardBody>
        </Card>
      </div>
    </div>
  )
}
