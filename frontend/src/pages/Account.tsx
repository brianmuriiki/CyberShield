import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { get, post, request } from '../api'
import type { ReactNode } from 'react'
import { useAuth } from '../auth'

type Bag = Record<string, any>
function AccountPanel({ title, description, children }: { title: string; description: string; children: ReactNode }) {
  return <section className="panel detail-panel"><div className="panel-heading"><div><h2>{title}</h2><p>{description}</p></div></div>{children}</section>
}

function deliveryMessage(prefix: string, sent: boolean, delivery?: string) {
  if (!sent) return 'Could not deliver the verification email.'
  if (delivery === 'outbox') return `${prefix} Development mode wrote it to data/outbox — no real email was sent.`
  return `${prefix} Email sent.`
}

export function AccountPage() {
  const { state, refresh } = useAuth()
  const qc = useQueryClient()
  const user = state.status === 'ready' ? state.me.user : null
  const [profileName, setProfileName] = useState(user?.name ?? '')
  const [inviteToken, setInviteToken] = useState('')
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [message, setMessage] = useState('')
  const [actionError, setActionError] = useState('')

  useEffect(() => { setProfileName(user?.name ?? '') }, [user?.name])

  const sessions = useQuery({ queryKey: ['sessions'], queryFn: () => get<Bag>('/auth/sessions') })

  const profile = useMutation({
    mutationFn: () => request('PATCH', '/auth/me', { name: profileName }),
    onSuccess: async () => {
      setActionError('')
      setMessage('Profile name updated.')
      await refresh()
      await qc.invalidateQueries({ queryKey: ['overview'] })
    },
    onError: (err) => setActionError((err as Error).message),
  })
  const acceptInvite = useMutation({
    mutationFn: () => post<Bag>('/invitations/accept', { token: inviteToken }),
    onSuccess: async (d) => {
      setInviteToken('')
      setActionError('')
      setMessage(d.organisation?.name ? `Invitation accepted — you joined ${d.organisation.name}.` : 'Invitation accepted.')
      await refresh()
      await qc.invalidateQueries({ queryKey: ['overview'] })
    },
    onError: (err) => setActionError((err as Error).message),
  })
  const password = useMutation({
    mutationFn: () => post('/auth/change-password', { current_password: current, new_password: next }),
    onSuccess: async () => {
      setCurrent(''); setNext(''); setActionError('')
      setMessage('Password changed. Other sessions have been signed out.')
      await qc.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => setActionError((err as Error).message),
  })
  const verify = useMutation({
    mutationFn: () => post<Bag>('/auth/verify-email/request'),
    onSuccess: (d) => {
      setActionError('')
      setMessage(d.already_verified ? 'Email is already verified.' : deliveryMessage('Verification email requested.', !!d.sent, d.delivery))
    },
    onError: (err) => setActionError((err as Error).message),
  })
  const revokeOthers = useMutation({
    mutationFn: () => post<Bag>('/auth/sessions/revoke-others'),
    onSuccess: async (d) => {
      setActionError('')
      setMessage(`${d.ended ?? 0} other sessions ended.`)
      await qc.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => setActionError((err as Error).message),
  })
  const endSession = useMutation({
    mutationFn: (id: number) => request('DELETE', `/auth/sessions/${id}`),
    onSuccess: async () => {
      setActionError('')
      await qc.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => setActionError((err as Error).message),
  })

  return <>
    <div className="page-heading"><div><div className="eyebrow">PERSONAL SECURITY</div><h1>Account settings</h1><p>Manage your profile, sign-in security, and active sessions.</p></div></div>
    {message && <div className="success-note">✓ {message}<button onClick={() => setMessage('')}>×</button></div>}
    {actionError && <p className="error">{actionError}</p>}
    <div className="two-column account-columns">
      <AccountPanel title="Profile" description="Account details and email verification">
        <div className="profile-card"><div className="avatar large-avatar">{(user?.name || user?.email || '?').slice(0, 1).toUpperCase()}</div><div><b>{user?.name || 'CyberShield user'}</b><span>{user?.email}</span></div></div>
        <form className="settings-form" onSubmit={(e: FormEvent) => { e.preventDefault(); setMessage(''); profile.mutate() }}>
          <label>Display name<input value={profileName} onChange={(e) => setProfileName(e.target.value)} required maxLength={100} /></label>
          <button disabled={profile.isPending}>Save name</button>
        </form>
        <div className="verify-status"><span>Email status</span><b className={user?.email_verified ? 'text-green' : 'text-amber'}>{user?.email_verified ? 'Verified' : 'Not verified'}</b></div>
        {!user?.email_verified && <button className="primary-button" disabled={verify.isPending} onClick={() => { setMessage(''); verify.mutate() }}>Send verification email</button>}
        <p className="token-help"><Link to="/verify-email">Enter an email verification token</Link></p>
      </AccountPanel>
      <AccountPanel title="Change password" description="Choose a strong, unique password">
        <form className="settings-form" onSubmit={(e: FormEvent) => { e.preventDefault(); setMessage(''); password.mutate() }}>
          <label>Current password<input type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} /></label>
          <label>New password<input type="password" autoComplete="new-password" required minLength={12} value={next} onChange={(e) => setNext(e.target.value)} /></label>
          <button disabled={password.isPending}>Update password</button>
        </form>
      </AccountPanel>
    </div>
    <AccountPanel title="Active sessions" description="Review where your account is signed in">
      <div className="session-toolbar"><span>{sessions.data?.sessions?.length ?? 0} active sessions</span><button className="quiet-button" onClick={() => revokeOthers.mutate()} disabled={revokeOthers.isPending}>Sign out all other sessions</button></div>
      {sessions.isError && <p className="error">{sessions.error.message}</p>}
      {sessions.isPending && <p className="loading-state">Loading sessions…</p>}
      <div className="session-list">{(sessions.data?.sessions ?? []).map((s: Bag) => <div className="session-row" key={s.id}>
        <span className="session-icon">▣</span>
        <div><b>{s.user_agent || 'Unknown browser'} {s.current && <span className="current-label">CURRENT</span>}</b><small>{s.ip || 'Unknown IP'} · Last active {new Date(s.last_seen_at).toLocaleString()}</small></div>
        <span className="session-expiry">Expires {new Date(s.expires_at).toLocaleDateString()}</span>
        {!s.current && <button className="danger-button" disabled={endSession.isPending} onClick={() => endSession.mutate(s.id)}>End session</button>}
      </div>)}</div>
    </AccountPanel>
    <AccountPanel title="Account access" description="Current organisation memberships and roles">
      <div className="membership-list">{state.status === 'ready' && state.me.memberships.map((m) => <div key={m.org_id}><span className="org-card-icon">{m.org_name.slice(0, 1).toUpperCase()}</span><b>{m.org_name}</b><span className="role-chip">{m.role}</span></div>)}</div>
    </AccountPanel>
    <AccountPanel title="Accept an invitation" description="Join an organisation with a one-time invitation token">
      <form className="filter-row" onSubmit={(e: FormEvent) => { e.preventDefault(); setMessage(''); acceptInvite.mutate() }}>
        <input placeholder="Paste invitation token" value={inviteToken} onChange={(e) => setInviteToken(e.target.value)} required />
        <button disabled={acceptInvite.isPending}>Accept invitation</button>
      </form>
      <p className="muted">Your email must be verified before you can accept an invitation. You can also open invitation links directly at <Link to="/accept-invite">/accept-invite</Link>.</p>
    </AccountPanel>
  </>
}
