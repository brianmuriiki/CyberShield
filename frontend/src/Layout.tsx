import { Link, Navigate, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from './auth'

export function RequireAuth() {
  const { state, refresh } = useAuth()
  const location = useLocation()
  if (state.status === 'loading') return <p className="page muted">Loading…</p>
  if (state.status === 'unavailable') {
    return (
      <main className="narrow">
        <div className="card">
          <h1>CyberShield is not reachable</h1>
          <p className="muted">The server did not answer. Check that it is running, then try again.</p>
          <button onClick={() => void refresh()}>Try again</button>
        </div>
      </main>
    )
  }
  if (state.status === 'anonymous') {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />
  }
  return <Outlet />
}

export function Layout() {
  const { state, logout } = useAuth()
  if (state.status !== 'ready') return null
  const { user } = state.me
  return (
    <>
      <header className="top">
        <Link to="/" className="brand">
          CyberShield
        </Link>
        <span>
          <span className="muted">{user.name || user.email}</span>{' '}
          <button className="secondary" onClick={() => void logout().catch(() => undefined)}>
            Sign out
          </button>
        </span>
      </header>
      <main className="page">
        <Outlet />
      </main>
    </>
  )
}
