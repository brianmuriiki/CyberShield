import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth'
import { AuthFrame } from '../components/AuthFrame'
import { OAuthButtons } from '../components/OAuthButtons'

const oauthMessages: Record<string, string> = {
  provider_not_configured: 'Google and GitHub sign-in need provider credentials in the backend environment.',
  invalid_state: 'The sign-in request expired or could not be verified. Please try again.',
  cancelled: 'Sign-in was cancelled. You can try again whenever you’re ready.',
  verified_email_required: 'Use a verified email address with your Google or GitHub account.',
  registration_closed: 'New account registration is currently closed.',
  account_disabled: 'This account is disabled. Contact your workspace administrator.',
  provider_error: 'The identity provider could not complete sign-in. Please try again.',
  account_error: 'CyberShield could not finish signing you in. Please try again.',
}

export function LoginPage() {
  const { state, login } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState<string | null>(() => {
    const key = new URLSearchParams(location.search).get('oauth_error')
    return key ? oauthMessages[key] ?? oauthMessages.provider_error : null
  })
  const [busy, setBusy] = useState(false)

  if (state.status === 'ready') return <Navigate to="/" replace />
  const from = (location.state as { from?: string } | null)?.from ?? '/'

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(email, password)
      navigate(from, { replace: true })
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign in failed')
      setBusy(false)
    }
  }

  return (
    <AuthFrame eyebrow="WELCOME BACK" title="Welcome back" description="Sign in to your CyberShield workspace.">
      <form className="auth-card-form" onSubmit={submit}>
        <label htmlFor="email">Email address</label>
        <div className="auth-input-wrap">
          <svg className="auth-input-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m4 7 8 6 8-6"/></svg>
          <input id="email" type="email" autoComplete="username" required value={email}
                 onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" />
        </div>
        <label className="auth-password-label" htmlFor="password">Password</label>
        <div className="auth-input-wrap">
          <svg className="auth-input-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg>
          <input id="password" type={showPassword ? 'text' : 'password'} autoComplete="current-password" required value={password}
                 onChange={(e) => setPassword(e.target.value)} placeholder="Enter your password" />
          <button className="auth-password-toggle" type="button" onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? 'Hide password' : 'Show password'}>
            {showPassword ? '◉' : '◎'}
          </button>
        </div>
        <div className="auth-forgot-row"><Link className="field-link" to="/forgot-password">Forgot password?</Link></div>
        {error && <p className="error auth-error" role="alert">{error}</p>}
        <button className="auth-submit" type="submit" disabled={busy}>{busy ? <><span className="button-spinner"/> Signing in…</> : <>Login <span>→</span></>}</button>
        <OAuthButtons />
        <p className="auth-bottom"><span>Don’t have an account?</span><Link to="/register">Sign up</Link></p>
      </form>
    </AuthFrame>
  )
}
