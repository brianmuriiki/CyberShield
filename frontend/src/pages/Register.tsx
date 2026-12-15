import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth'

export function RegisterPage() {
  const { state, register } = useAuth()
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (state.status === 'ready') return <Navigate to="/" replace />

  async function submit(event: FormEvent) {
    event.preventDefault()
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
    <main className="narrow">
      <h1>CyberShield</h1>
      <form className="card" onSubmit={submit}>
        <h2>Create your account</h2>
        <label htmlFor="name">Name</label>
        <input id="name" autoComplete="name" maxLength={100} value={name}
               onChange={(e) => setName(e.target.value)} />
        <label htmlFor="email">Email</label>
        <input id="email" type="email" autoComplete="username" required value={email}
               onChange={(e) => setEmail(e.target.value)} />
        <label htmlFor="password">Password</label>
        <input id="password" type="password" autoComplete="new-password" required minLength={12}
               maxLength={128} value={password} onChange={(e) => setPassword(e.target.value)} />
        <p className="muted">At least 12 characters. A passphrase of several words works well.</p>
        {error && <p className="error" role="alert">{error}</p>}
        <p><button type="submit" disabled={busy}>{busy ? 'Creating…' : 'Create account'}</button></p>
        <p className="muted">Already have an account? <Link to="/login">Sign in</Link></p>
      </form>
    </main>
  )
}
