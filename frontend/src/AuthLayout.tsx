import { useEffect, useRef, useState } from 'react'
import type { FormEvent, InputHTMLAttributes, PointerEvent } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from './auth'
import { OAuthButtons } from './components/OAuthButtons'
import './auth.css'

type FieldProps = { id: string; label: string; value: string; onChange: (value: string) => void } &
  Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange' | 'id'>

function Field({ id, label, value, onChange, ...rest }: FieldProps) {
  return <>
    <label htmlFor={id}>{label}</label>
    <input id={id} value={value} onChange={(event) => onChange(event.target.value)} {...rest}/>
  </>
}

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

function SignInForm({ onSwitch, initialError }: { onSwitch: () => void; initialError: string | null }) {
  const { login } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState<string | null>(initialError)
  const [busy, setBusy] = useState(false)
  const from = (location.state as { from?: string } | null)?.from ?? '/'

  async function submit(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(null)
    try { await login(email, password); navigate(from, { replace: true }) }
    catch (err) { setError(err instanceof Error ? err.message : 'Could not sign in'); setBusy(false) }
  }

  return <form className="badge-form" onSubmit={submit}>
    <h2 className="badge-title">Sign in</h2>
    <Field id="login-email" label="Email" type="email" autoComplete="username" required value={email} onChange={setEmail}/>
    <label htmlFor="login-password">Password</label>
    <div className="badge-input-wrap">
      <input id="login-password" type={showPassword ? 'text' : 'password'} autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)}/>
      <button className="badge-password-toggle" type="button" onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? 'Hide password' : 'Show password'}>{showPassword ? 'Hide' : 'Show'}</button>
    </div>
    <div className="badge-forgot"><Link to="/forgot-password">Forgot password?</Link></div>
    {error && <p className="badge-error" role="alert">{error}</p>}
    <button className="badge-submit" type="submit" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
    <div className="badge-oauth"><OAuthButtons/></div>
    <p className="badge-switch">New to CyberShield? <button type="button" onClick={onSwitch}>Create an account</button></p>
  </form>
}

function RegisterForm({ onSwitch }: { onSwitch: () => void }) {
  const { register } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const from = (location.state as { from?: string } | null)?.from ?? '/'
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const filled = Math.min(password.length / 12, 1)

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (password !== confirmPassword) { setError('Passwords do not match.'); return }
    setBusy(true); setError(null)
    try { await register(email, password, name); navigate(from, { replace: true }) }
    catch (err) { setError(err instanceof Error ? err.message : 'Could not create the account'); setBusy(false) }
  }

  return <form className="badge-form" onSubmit={submit}>
    <h2 className="badge-title">Create your account</h2>
    <Field id="register-name" label="Name" autoComplete="name" maxLength={100} value={name} onChange={setName}/>
    <Field id="register-email" label="Email" type="email" autoComplete="username" required value={email} onChange={setEmail}/>
    <Field id="register-password" label="Password" type="password" autoComplete="new-password" required minLength={12} maxLength={128} value={password} onChange={setPassword}/>
    <div className="badge-meter"><span data-ok={password.length >= 12} style={{ width: `${filled * 100}%` }}/></div>
    <p className="badge-hint">At least 12 characters. A few random words work well.</p>
    <Field id="register-confirm-password" label="Confirm password" type="password" autoComplete="new-password" required minLength={12} maxLength={128} value={confirmPassword} onChange={setConfirmPassword}/>
    {error && <p className="badge-error" role="alert">{error}</p>}
    <button className="badge-submit" type="submit" disabled={busy}>{busy ? 'Creating…' : 'Create account'}</button>
    <div className="badge-oauth"><OAuthButtons/></div>
    <p className="badge-switch">Already registered? <button type="button" onClick={onSwitch}>Sign in</button></p>
  </form>
}

export function AuthLayout() {
  const { state, refresh } = useAuth()
  const location = useLocation()
  const { pathname, search } = location
  const navigate = useNavigate()
  const mode = pathname === '/register' ? 'register' : 'login'
  const tilt = useRef<HTMLDivElement>(null)
  const firstRender = useRef(true)
  const oauthErrorKey = new URLSearchParams(search).get('oauth_error')
  const initialError = oauthErrorKey ? oauthMessages[oauthErrorKey] ?? oauthMessages.provider_error : null

  useEffect(() => {
    if (firstRender.current) { firstRender.current = false; return }
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const id = window.setTimeout(() => document.getElementById(mode === 'login' ? 'login-email' : 'register-name')?.focus(), reduce ? 0 : 420)
    return () => window.clearTimeout(id)
  }, [mode])

  function move(event: PointerEvent<HTMLDivElement>) {
    const el = tilt.current
    if (!el || event.pointerType === 'touch' || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const box = event.currentTarget.getBoundingClientRect()
    const x = (event.clientX - box.left) / box.width - .5
    const y = (event.clientY - box.top) / box.height - .5
    el.style.setProperty('--ry', `${x * 10}deg`); el.style.setProperty('--rx', `${-y * 8}deg`)
    el.style.setProperty('--mx', `${(x + .5) * 100}%`); el.style.setProperty('--my', `${(y + .5) * 100}%`)
  }
  function rest() { tilt.current?.style.setProperty('--rx', '0deg'); tilt.current?.style.setProperty('--ry', '0deg') }

  const from = (location.state as { from?: string } | null)?.from ?? '/'
  if (state.status === 'ready') return <Navigate to={from} replace/>
  if (state.status === 'loading') return <main className="auth-scene"><p>Loading your secure sign-in…</p></main>
  if (state.status === 'unavailable') return <main className="auth-scene"><section className="badge-unavailable"><h1>CyberShield is not reachable</h1><p>The server did not answer. Check that it is running, then try again.</p><button onClick={() => void refresh()}>Try again</button></section></main>

  return <main className="auth-scene">
    <section className="auth-copy"><p className="auth-brand">CyberShield</p><h1>See who is knocking. Decide how hard to answer.</h1><p>CyberShield watches your sites and servers, rates every threat, and responds in proportion. Serious blocks wait for your approval.</p></section>
    <div onPointerMove={move} onPointerLeave={rest}>
      <div className="badge-float"><div className="badge-tilt" ref={tilt}>
        <div className={`badge-flip${mode === 'register' ? ' is-back' : ''}`}>
          <div className="badge-face front" inert={mode !== 'login'}><SignInForm initialError={initialError} onSwitch={() => navigate('/register', { state: location.state })}/></div>
          <div className="badge-face back" inert={mode !== 'register'}><RegisterForm onSwitch={() => navigate('/login', { state: location.state })}/></div>
        </div>
      </div></div>
    </div>
  </main>
}
