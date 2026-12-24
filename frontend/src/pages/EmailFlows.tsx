import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { post } from '../api'
import { useAuth } from '../auth'

/**
 * Email links put the one-time token in the URL fragment (`#token=...`) so it is
 * never sent to the server or leaked in Referer headers. Older/manual links may
 * still use `?token=...`, so read both.
 */
function readToken(params: URLSearchParams): string {
  const query = params.get('token')
  if (query) return query
  if (typeof window === 'undefined') return ''
  const hash = window.location.hash.replace(/^#/, '')
  return new URLSearchParams(hash).get('token') ?? ''
}

function AuthBrand() {
  return <Link className="brand auth-brand" to="/login">
    <span className="brand-mark">C</span>
    <span>CYBERSHIELD<small>THREAT INTELLIGENCE</small></span>
  </Link>
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState('')
  const [done, setDone] = useState(false)
  const [delivery, setDelivery] = useState('')
  const [error, setError] = useState('')

  async function submit(e: FormEvent) {
    e.preventDefault(); setError('')
    try {
      const result = await post<{ message: string; delivery?: string }>('/auth/forgot-password', { email })
      setDelivery(result.delivery ?? '')
      setDone(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not send request')
    }
  }

  return <main className="narrow auth-flow">
    <AuthBrand />
    <form className="card" onSubmit={submit}>
      <div className="eyebrow">ACCOUNT RECOVERY</div>
      <h1>Reset your password</h1>
      <p>Enter your account email and we’ll send a reset link if it matches an account.</p>
      {done
        ? <div className="success-note">
            If that address belongs to an account, a reset email has been prepared.
            {delivery === 'outbox' && <span> Development mode: no real email was sent; the message was written to <code>data/outbox/</code>.</span>}
          </div>
        : <>
            <label>Email address<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
            <button>Send reset email</button>
            {error && <p className="error">{error}</p>}
          </>}
      <p className="auth-bottom"><Link to="/login">Back to sign in</Link></p>
    </form>
  </main>
}

export function ResetPasswordPage() {
  const [params] = useSearchParams()
  const [token, setToken] = useState(() => readToken(params))
  const [password, setPassword] = useState('')
  const [done, setDone] = useState(false)
  const [error, setError] = useState('')

  async function submit(e: FormEvent) {
    e.preventDefault(); setError('')
    try {
      await post('/auth/reset-password', { token, new_password: password })
      setDone(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not reset password')
    }
  }

  return <main className="narrow auth-flow">
    <AuthBrand />
    <form className="card" onSubmit={submit}>
      <div className="eyebrow">ACCOUNT RECOVERY</div>
      <h1>Choose a new password</h1>
      <p>Paste the one-time reset token from your email and set a new password.</p>
      {done
        ? <div className="success-note">Password updated. <Link to="/login">Sign in</Link></div>
        : <>
            <label>Reset token<input required value={token} onChange={(e) => setToken(e.target.value)} /></label>
            <label>New password<input type="password" minLength={12} autoComplete="new-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
            <button>Update password</button>
            {error && <p className="error">{error}</p>}
          </>}
      <p className="auth-bottom"><Link to="/login">Back to sign in</Link></p>
    </form>
  </main>
}

export function VerifyEmailPage() {
  const [params] = useSearchParams()
  const [token, setToken] = useState(() => readToken(params))
  const [done, setDone] = useState(false)
  const [error, setError] = useState('')

  async function submit(e: FormEvent) {
    e.preventDefault(); setError('')
    try {
      await post('/auth/verify-email', { token })
      setDone(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not verify email')
    }
  }

  return <main className="narrow auth-flow">
    <AuthBrand />
    <form className="card" onSubmit={submit}>
      <div className="eyebrow">EMAIL VERIFICATION</div>
      <h1>Verify your email</h1>
      <p>Enter the verification token sent to your email address.</p>
      {done
        ? <div className="success-note">Email verified. <Link to="/">Continue to workspace</Link></div>
        : <>
            <label>Verification token<input required value={token} onChange={(e) => setToken(e.target.value)} /></label>
            <button>Verify email</button>
            {error && <p className="error">{error}</p>}
          </>}
      <p className="auth-bottom"><Link to="/">Back to workspace</Link></p>
    </form>
  </main>
}

export function AcceptInvitePage() {
  const [params] = useSearchParams()
  const [token, setToken] = useState(() => readToken(params))
  const [done, setDone] = useState<{ organisation: { id: string; name: string }; role: string } | null>(null)
  const [error, setError] = useState('')
  const { refresh } = useAuth()
  const qc = useQueryClient()

  async function submit(e: FormEvent) {
    e.preventDefault(); setError('')
    try {
      const result = await post<{ organisation: { id: string; name: string }; role: string }>(
        '/invitations/accept', { token },
      )
      setDone(result)
      await refresh()
      await qc.invalidateQueries({ queryKey: ['overview'] })
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not accept invitation')
    }
  }

  return <main className="narrow auth-flow">
    <AuthBrand />
    <form className="card" onSubmit={submit}>
      <div className="eyebrow">TEAM INVITATION</div>
      <h1>Join an organisation</h1>
      <p>Accept your one-time invitation to access the organisation’s projects.</p>
      {done
        ? <div className="success-note">
            You joined <b>{done.organisation.name}</b> as {done.role}.{' '}
            <Link to={`/orgs/${done.organisation.id}`}>Open organisation</Link>
          </div>
        : <>
            <label>Invitation token<input required value={token} onChange={(e) => setToken(e.target.value)} /></label>
            <button>Accept invitation</button>
            <p className="muted">Your email address must be verified before you can accept an invitation. You can verify it from your <Link to="/account">account page</Link>.</p>
            {error && <p className="error">{error}</p>}
          </>}
      <p className="auth-bottom"><Link to="/">Back to workspace</Link></p>
    </form>
  </main>
}
