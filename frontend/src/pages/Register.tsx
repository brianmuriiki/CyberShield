import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth'
import { AuthFrame } from '../components/AuthFrame'
import { OAuthButtons } from '../components/OAuthButtons'

export function RegisterPage() {
  const { state, register } = useAuth()
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (state.status === 'ready') return <Navigate to="/" replace />

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      await register(email, password, name)
      navigate('/', { replace: true })
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed')
      setBusy(false)
    }
  }

  return (
    <AuthFrame eyebrow="GET STARTED" title="Create your account" description="Set up your secure CyberShield workspace.">
      <form className="auth-card-form" onSubmit={submit}>
        <label htmlFor="name">Your name <span className="optional">OPTIONAL</span></label>
        <input id="name" autoComplete="name" maxLength={100} value={name}
               onChange={(e) => setName(e.target.value)} placeholder="How should we address you?" />
        <label htmlFor="email">Work email</label>
        <input id="email" type="email" autoComplete="username" required value={email}
               onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" />
        <label htmlFor="password">Create a password</label>
        <input id="password" type="password" autoComplete="new-password" required minLength={12}
               maxLength={128} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="At least 12 characters" />
        <label htmlFor="confirm-password">Confirm password</label>
        <input id="confirm-password" type="password" autoComplete="new-password" required minLength={12}
               maxLength={128} value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} placeholder="Re-enter your password" />
        <p className="auth-hint"><span>✳</span> A passphrase of several words works well.</p>
        {error && <p className="error auth-error" role="alert">{error}</p>}
        <button className="auth-submit" type="submit" disabled={busy}>{busy ? <><span className="button-spinner"/> Creating your account…</> : <>Create account <span>↗</span></>}</button>
        <OAuthButtons />
        <p className="auth-bottom"><span>Already have an account?</span><Link to="/login">Sign in <b>→</b></Link></p>
      </form>
    </AuthFrame>
  )
}
