import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { Card, CardBody } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { api, ApiError } from '../lib/api'
import { useInvalidateAuth } from '../lib/auth'

export function LoginPage() {
  const navigate = useNavigate()
  const invalidateAuth = useInvalidateAuth()

  const { data: setupStatus, isLoading: checkingSetup } = useQuery({
    queryKey: ['setup-required'],
    queryFn: api.setupRequired,
    retry: false,
  })
  const isSetup = setupStatus?.setup_required ?? false

  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [setupToken, setSetupToken] = useState('')

  const submit = useMutation({
    mutationFn: () => (isSetup ? api.register(email, name, password, undefined, setupToken) : api.login(email, password)),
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
          <p className="text-xs text-text-muted">Dynamic &amp; Static Analysis Security Suite</p>
        </div>

        <Card>
          <CardBody className="space-y-4 pt-6">
            <div>
              <h1 className="text-base font-semibold text-text">
                {isSetup ? 'Create the admin account' : 'Sign in'}
              </h1>
              <p className="mt-0.5 text-xs text-text-muted">
                {isSetup
                  ? 'No accounts exist yet — this one becomes the first admin.'
                  : 'Enter your credentials to access the dashboard.'}
              </p>
            </div>

            {!checkingSetup && (
              <form
                className="space-y-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  submit.mutate()
                }}
              >
                {isSetup && (
                  <>
                    <Input
                      label="Setup token"
                      value={setupToken}
                      onChange={(e) => setSetupToken(e.target.value)}
                      required
                      autoComplete="off"
                      placeholder="Printed in the Nyxel server console"
                    />
                    <Input label="Name" value={name} onChange={(e) => setName(e.target.value)} required />
                  </>
                )}
                <Input
                  label="Email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  autoComplete="username"
                />
                <Input
                  label="Password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  minLength={isSetup ? 8 : undefined}
                  autoComplete={isSetup ? 'new-password' : 'current-password'}
                />

                {submit.isError && (
                  <p className="rounded-md bg-critical-soft px-3 py-2 text-xs text-critical">
                    {submit.error instanceof ApiError ? submit.error.message : 'Something went wrong.'}
                  </p>
                )}

                <Button type="submit" className="w-full" loading={submit.isPending}>
                  {isSetup ? 'Create Account' : 'Sign In'}
                </Button>
              </form>
            )}
          </CardBody>
        </Card>

        {!isSetup && (
          <p className="mt-4 text-center text-xs text-text-muted">
            Need access? Ask an admin to invite you.
          </p>
        )}
      </div>
    </div>
  )
}
