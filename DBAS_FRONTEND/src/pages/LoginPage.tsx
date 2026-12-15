import { useState, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { Card, CardBody } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { api, ApiError } from '../lib/api'
import { useInvalidateAuth } from '../lib/auth'

type View = 'signin' | 'signup' | 'forgot'

export function AuthCardFrame({ children, footer }: { children: ReactNode; footer?: ReactNode }) {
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
          <CardBody className="space-y-4 pt-6">{children}</CardBody>
        </Card>
        {footer && <div className="mt-4 text-center text-xs text-text-muted">{footer}</div>}
      </div>
    </div>
  )
}

export function ErrorNote({ error }: { error: unknown }) {
  return (
    <p className="rounded-md bg-critical-soft px-3 py-2 text-xs text-critical">
      {error instanceof ApiError ? error.message : 'Something went wrong.'}
    </p>
  )
}

const linkClass = 'font-medium text-accent hover:underline'

export function LoginPage() {
  const navigate = useNavigate()
  const invalidateAuth = useInvalidateAuth()

  const { data: setupStatus, isLoading: checkingSetup } = useQuery({
    queryKey: ['setup-required'],
    queryFn: api.setupRequired,
    retry: false,
  })
  const isSetup = setupStatus?.setup_required ?? false
  const signupEnabled = setupStatus?.signup_enabled ?? false

  const [view, setView] = useState<View>('signin')
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [setupToken, setSetupToken] = useState('')
  const [workspaceName, setWorkspaceName] = useState('')
  const [acceptTerms, setAcceptTerms] = useState(false)

  const creating = isSetup || view === 'signup'

  const submit = useMutation({
    mutationFn: () => {
      if (isSetup) return api.register(email, name, password, undefined, setupToken, workspaceName)
      if (view === 'signup') return api.register(email, name, password, undefined, undefined, workspaceName, acceptTerms)
      return api.login(email, password)
    },
    onSuccess: () => {
      invalidateAuth()
      navigate('/dashboard')
    },
  })

  const forgot = useMutation({ mutationFn: () => api.forgotPassword(email) })

  const switchTo = (next: View) => {
    submit.reset()
    forgot.reset()
    setView(next)
  }

  if (view === 'forgot' && !isSetup) {
    return (
      <AuthCardFrame
        footer={
          <button type="button" className={linkClass} onClick={() => switchTo('signin')}>
            Back to sign in
          </button>
        }
      >
        <div>
          <h1 className="text-base font-semibold text-text">Reset your password</h1>
          <p className="mt-0.5 text-xs text-text-muted">We'll email you a link to choose a new password.</p>
        </div>
        {forgot.isSuccess ? (
          <p className="rounded-md bg-surface-alt px-3 py-2 text-xs text-text-secondary">
            If an account exists for {email}, a reset link is on its way. It expires in 1 hour.
          </p>
        ) : (
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault()
              forgot.mutate()
            }}
          >
            <Input
              label="Email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              autoComplete="username"
            />
            {forgot.isError && <ErrorNote error={forgot.error} />}
            <Button type="submit" className="w-full" loading={forgot.isPending}>
              Send Reset Link
            </Button>
          </form>
        )}
      </AuthCardFrame>
    )
  }

  const heading = isSetup ? 'Create the admin account' : view === 'signup' ? 'Create your account' : 'Sign in'
  const subheading = isSetup
    ? 'No accounts exist yet — this one becomes the first admin.'
    : view === 'signup'
      ? 'You get your own workspace. Invite your team once you’re in.'
      : 'Enter your credentials to access the dashboard.'

  let footer: ReactNode = null
  if (!isSetup) {
    if (view === 'signup') {
      footer = (
        <>
          Already have an account?{' '}
          <button type="button" className={linkClass} onClick={() => switchTo('signin')}>
            Sign in
          </button>
        </>
      )
    } else if (signupEnabled) {
      footer = (
        <>
          New to Nyxel?{' '}
          <button type="button" className={linkClass} onClick={() => switchTo('signup')}>
            Create an account
          </button>
        </>
      )
    } else {
      footer = 'Need access? Ask an admin to invite you.'
    }
  }

  return (
    <AuthCardFrame footer={footer}>
      <div>
        <h1 className="text-base font-semibold text-text">{heading}</h1>
        <p className="mt-0.5 text-xs text-text-muted">{subheading}</p>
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
            <Input
              label="Setup token"
              value={setupToken}
              onChange={(e) => setSetupToken(e.target.value)}
              required
              autoComplete="off"
              placeholder="Printed in the Nyxel server console"
            />
          )}
          {creating && (
            <>
              <Input label="Name" value={name} onChange={(e) => setName(e.target.value)} required />
              <Input
                label="Workspace name"
                hint="Optional"
                value={workspaceName}
                onChange={(e) => setWorkspaceName(e.target.value)}
                placeholder="Your company or team"
                maxLength={80}
              />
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
            minLength={creating ? 8 : undefined}
            autoComplete={creating ? 'new-password' : 'current-password'}
          />
          {view === 'signin' && !isSetup && (
            <div className="-mt-1 text-right">
              <button type="button" className={`text-xs ${linkClass}`} onClick={() => switchTo('forgot')}>
                Forgot password?
              </button>
            </div>
          )}

          {view === 'signup' && !isSetup && (
            <label className="flex items-start gap-2 text-xs text-text-secondary">
              <input
                type="checkbox"
                checked={acceptTerms}
                onChange={(e) => setAcceptTerms(e.target.checked)}
                className="mt-0.5"
                required
              />
              <span>
                I agree to the{' '}
                <Link to="/legal/terms" target="_blank" className={linkClass}>
                  Terms of Service
                </Link>{' '}
                and{' '}
                <Link to="/legal/acceptable-use" target="_blank" className={linkClass}>
                  Acceptable Use Policy
                </Link>
                , and I’ll only test systems I’m authorized to test.
              </span>
            </label>
          )}

          {submit.isError && <ErrorNote error={submit.error} />}

          <Button type="submit" className="w-full" loading={submit.isPending}>
            {creating ? 'Create Account' : 'Sign In'}
          </Button>
        </form>
      )}
    </AuthCardFrame>
  )
}
