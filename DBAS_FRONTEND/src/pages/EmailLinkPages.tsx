import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import { CheckCircle2 } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Spinner } from '../components/ui/Misc'
import { api } from '../lib/api'
import { useInvalidateAuth } from '../lib/auth'
import { AuthCardFrame, ErrorNote } from './LoginPage'

const linkClass = 'font-medium text-accent hover:underline'

/** Landing page for the link in the verification email. */
export function VerifyEmailPage() {
  const [params] = useSearchParams()
  const token = params.get('token') || ''
  const invalidateAuth = useInvalidateAuth()
  const verify = useMutation({
    mutationFn: () => api.verifyEmail(token),
    onSuccess: () => invalidateAuth(),
  })
  // The token is single-use: StrictMode's double effect run must not spend
  // it twice and then show the second attempt's "invalid link" error.
  const started = useRef(false)
  useEffect(() => {
    if (token && !started.current) {
      started.current = true
      verify.mutate()
    }
  }, [token, verify])

  return (
    <AuthCardFrame
      footer={
        <Link to="/dashboard" className={linkClass}>
          Go to the dashboard
        </Link>
      }
    >
      <h1 className="text-base font-semibold text-text">Verify your email</h1>
      {!token && <p className="text-xs text-text-muted">This link is missing its token. Open the link from the email again.</p>}
      {verify.isPending && (
        <div className="flex items-center gap-2 text-xs text-text-muted">
          <Spinner /> Verifying…
        </div>
      )}
      {verify.isSuccess && (
        <p className="flex items-center gap-2 text-sm text-text">
          <CheckCircle2 className="size-4 text-success" /> Your email is verified. You can run scans now.
        </p>
      )}
      {verify.isError && (
        <>
          <ErrorNote error={verify.error} />
          <p className="text-xs text-text-muted">Sign in and use “Resend email” on the banner to get a new link.</p>
        </>
      )}
    </AuthCardFrame>
  )
}

/** Landing page for the link in the password-reset email. */
export function ResetPasswordPage() {
  const [params] = useSearchParams()
  const token = params.get('token') || ''
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const reset = useMutation({ mutationFn: () => api.resetPassword(token, password) })
  const mismatch = confirm.length > 0 && confirm !== password

  return (
    <AuthCardFrame
      footer={
        <Link to="/login" className={linkClass}>
          Back to sign in
        </Link>
      }
    >
      <div>
        <h1 className="text-base font-semibold text-text">Choose a new password</h1>
        <p className="mt-0.5 text-xs text-text-muted">This signs you out everywhere else.</p>
      </div>
      {reset.isSuccess ? (
        <p className="flex items-center gap-2 text-sm text-text">
          <CheckCircle2 className="size-4 text-success" /> Password updated.{' '}
          <Link to="/login" className={linkClass}>
            Sign in
          </Link>
        </p>
      ) : (
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            if (!mismatch) reset.mutate()
          }}
        >
          <Input
            label="New password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            minLength={8}
            autoComplete="new-password"
          />
          <Input
            label="Confirm new password"
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            required
            autoComplete="new-password"
          />
          {mismatch && <p className="text-xs text-critical">The passwords don’t match.</p>}
          {!token && <p className="text-xs text-critical">This link is missing its token. Open the link from the email again.</p>}
          {reset.isError && <ErrorNote error={reset.error} />}
          <Button type="submit" className="w-full" loading={reset.isPending} disabled={!token || mismatch}>
            Update Password
          </Button>
        </form>
      )}
    </AuthCardFrame>
  )
}
