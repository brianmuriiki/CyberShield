import { useEffect, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import { Link, NavLink, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { get, post, request } from '../api'
import { NewProject } from './Home'

type Bag = Record<string, any>

function Table({ headers, children }: { headers: string[]; children: ReactNode }) {
  return <div className="table-scroll"><table><thead><tr>{headers.map((h) => <th key={h}>{h}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
}

function OrgPanel({ title, description, children, action }: { title: string; description?: string; children: ReactNode; action?: ReactNode }) {
  return <section className="panel detail-panel">
    <div className="panel-heading"><div><h2>{title}</h2>{description && <p>{description}</p>}</div>{action}</div>
    {children}
  </section>
}

function deliveryMessage(sent: boolean, channel?: string) {
  if (!sent) return 'Email delivery unavailable; share this token securely.'
  if (channel === 'outbox') return 'Development mode: email saved to data/outbox — no real email was sent.'
  return 'Email sent to invitee.'
}

function Members({ id, owner }: { id: string; owner: boolean }) {
  const qc = useQueryClient()
  const members = useQuery({ queryKey: ['members', id], queryFn: () => get<Bag>(`/orgs/${id}/members`) })
  const invitations = useQuery({ queryKey: ['invitations', id], queryFn: () => get<Bag>(`/orgs/${id}/invitations`) })
  const [email, setEmail] = useState('')
  const [role, setRole] = useState('analyst')
  const [created, setCreated] = useState<Bag | null>(null)
  const [actionError, setActionError] = useState('')
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['members', id] })
    void qc.invalidateQueries({ queryKey: ['invitations', id] })
  }
  const invite = useMutation({
    mutationFn: () => post<Bag>(`/orgs/${id}/invitations`, { email, role }),
    onSuccess: async (d) => {
      setCreated(d); setEmail(''); setActionError('')
      await qc.invalidateQueries({ queryKey: ['invitations', id] })
    },
  })
  const changeRole = useMutation({
    mutationFn: ({ userId, nextRole }: { userId: number; nextRole: string }) =>
      request('PATCH', `/orgs/${id}/members/${userId}`, { role: nextRole }),
    onSuccess: refresh,
    onError: (err) => setActionError((err as Error).message),
  })
  const removeMember = useMutation({
    mutationFn: (userId: number) => request('DELETE', `/orgs/${id}/members/${userId}`),
    onSuccess: refresh,
    onError: (err) => setActionError((err as Error).message),
  })
  const revokeInvite = useMutation({
    mutationFn: (invitationId: number) => post(`/orgs/${id}/invitations/${invitationId}/revoke`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['invitations', id] }),
    onError: (err) => setActionError((err as Error).message),
  })
  const resendInvite = useMutation({
    mutationFn: (invitationId: number) => post<Bag>(`/orgs/${id}/invitations/${invitationId}/resend`),
    onSuccess: async (d) => {
      setCreated(d); setActionError('')
      await qc.invalidateQueries({ queryKey: ['invitations', id] })
    },
    onError: (err) => setActionError((err as Error).message),
  })
  if (members.isPending || invitations.isPending) return <p className="loading-state">Loading members…</p>
  if (members.isError) return <p className="error">{members.error.message}</p>
  if (invitations.isError) return <p className="error">{invitations.error.message}</p>
  return <>
    <OrgPanel title="Invite a teammate" description="Send a one-time invitation to join this organisation">
      <form className="filter-row" onSubmit={(e: FormEvent) => { e.preventDefault(); invite.mutate() }}>
        <input type="email" placeholder="name@company.com" required value={email} onChange={(e) => setEmail(e.target.value)} />
        <select value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="analyst">Analyst</option><option value="auditor">Auditor</option><option value="admin">Admin</option>
          {owner && <option value="owner">Owner</option>}
        </select>
        <button disabled={invite.isPending}>Send invitation</button>
      </form>
      {invite.isError && <p className="error">{(invite.error as Error).message}</p>}
      {created && <div className="secret-box">
        <b>Invitation token{created.invitation?.email ? ` for ${created.invitation.email}` : ''}</b>
        <code>{created.token}</code>
        <span>{deliveryMessage(!!created.email_sent, created.email_delivery)}</span>
        <button onClick={() => void navigator.clipboard?.writeText(created.token)}>Copy token</button>
      </div>}
    </OrgPanel>
    {actionError && <p className="error">{actionError}</p>}
    <OrgPanel title="Members">
      <Table headers={['Member', 'Email', 'Role', 'Actions']}>
        {(members.data?.members ?? []).map((m: Bag) => <tr key={m.user_id}>
          <td>{m.name || '—'}</td>
          <td>{m.email}</td>
          <td>
            <select value={m.role} disabled={!owner && m.role === 'owner' || changeRole.isPending} onChange={(e) => { setActionError(''); changeRole.mutate({ userId: m.user_id, nextRole: e.target.value }) }}>
              {owner && <option value="owner">owner</option>}
              <option value="admin">admin</option>
              <option value="analyst">analyst</option>
              <option value="auditor">auditor</option>
            </select>
          </td>
          <td><button className="danger-button" disabled={removeMember.isPending} onClick={() => { if (window.confirm(`Remove ${m.email} from this organisation?`)) { setActionError(''); removeMember.mutate(m.user_id) } }}>Remove</button></td>
        </tr>)}
      </Table>
      {!members.data?.members?.length && <p className="empty-text">No members listed.</p>}
      <p className="muted">To transfer ownership, promote another member to owner, then change your own role.</p>
    </OrgPanel>
    <OrgPanel title="Pending invitations">
      <Table headers={['Email', 'Role', 'Expires', '']}>
        {(invitations.data?.invitations ?? []).map((x: Bag) => <tr key={x.id}>
          <td>{x.email}</td><td>{x.role}</td>
          <td>{x.expires_at ? new Date(x.expires_at).toLocaleDateString() : '—'}{x.expired ? ' · expired' : ''}</td>
          <td className="table-actions">
            <button className="quiet-button" disabled={resendInvite.isPending} onClick={() => { setActionError(''); resendInvite.mutate(x.id) }}>Resend</button>
            {' '}
            <button className="quiet-button" disabled={revokeInvite.isPending} onClick={() => { setActionError(''); revokeInvite.mutate(x.id) }}>Revoke</button>
          </td>
        </tr>)}
      </Table>
      {!invitations.data?.invitations?.length && <p className="empty-text">No pending invitations.</p>}
    </OrgPanel>
  </>
}

function OrgAudit({ id }: { id: string }) {
  const q = useQuery({ queryKey: ['org-audit', id], queryFn: () => get<Bag>(`/orgs/${id}/audit?limit=100`) })
  if (q.isPending) return <p className="loading-state">Loading audit history…</p>
  if (q.isError) return <p className="error">{q.error.message}</p>
  return <OrgPanel title="Organisation activity">
    <Table headers={['Event', 'Actor', 'Project', 'Details', 'Time']}>
      {(q.data?.entries ?? []).map((r: Bag, i: number) => <tr key={r.id ?? i}>
        <td>{r.event}</td><td>{r.actor_email || r.actor}</td><td>{r.project_id ?? '—'}</td>
        <td><code>{JSON.stringify(r.details ?? {})}</code></td>
        <td>{r.time ? new Date(r.time).toLocaleString() : '—'}</td>
      </tr>)}
    </Table>
    {!q.data?.entries?.length && <p className="empty-text">No organisation activity found.</p>}
  </OrgPanel>
}

function OrgSettings({ id, name, role }: { id: string; name: string; role?: string }) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [orgName, setOrgName] = useState(name)
  const [saved, setSaved] = useState(false)
  useEffect(() => setOrgName(name), [name])
  const canManage = ['owner', 'admin'].includes(role ?? '')
  const rename = useMutation({
    mutationFn: () => request('PATCH', `/orgs/${id}`, { name: orgName }),
    onSuccess: async () => {
      setSaved(true)
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['organisation', id] }),
        qc.invalidateQueries({ queryKey: ['overview'] }),
      ])
    },
  })
  const archive = useMutation({
    mutationFn: () => request('DELETE', `/orgs/${id}`),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['overview'] })
      navigate('/')
    },
  })
  return <>
    <div className="page-heading">
      <div><div className="eyebrow">ORGANISATION SETTINGS</div><h1>Workspace settings</h1><p>Rename or retire this organisation for every member.</p></div>
    </div>
    {canManage && <OrgPanel title="Organisation name" description="Shown on organisation cards, invitations, and notifications">
      <form className="settings-form" onSubmit={(e: FormEvent) => { e.preventDefault(); setSaved(false); rename.mutate() }}>
        <label>Organisation name<input value={orgName} onChange={(e) => setOrgName(e.target.value)} required minLength={2} maxLength={100} /></label>
        <button disabled={rename.isPending}>Save name</button>
        {saved && <span className="success-inline">Saved</span>}
        {rename.isError && <p className="error">{(rename.error as Error).message}</p>}
      </form>
    </OrgPanel>}
    {role === 'owner' && <OrgPanel title="Retire organisation" description="Only owners can archive an organisation">
      <p className="muted">Archiving removes this organisation and all of its projects from every member’s workspace. Owners can restore it later from the Overview page.</p>
      <button className="danger-button" disabled={archive.isPending} onClick={() => { if (window.confirm('Archive this organisation for all members? You can restore it later from Overview.')) archive.mutate() }}>Archive organisation</button>
      {archive.isError && <p className="error">{(archive.error as Error).message}</p>}
    </OrgPanel>}
    {!canManage && <p className="empty-text">Only owners and admins can change organisation settings.</p>}
  </>
}

export function OrganisationPage() {
  const { orgId = '', section = 'projects' } = useParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [includeArchived, setIncludeArchived] = useState(false)
  const leave = useMutation({
    mutationFn: () => post(`/orgs/${orgId}/leave`),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['overview'] })
      navigate('/')
    },
  })
  const org = useQuery({ queryKey: ['organisation', orgId, includeArchived], queryFn: () => get<Bag>(`/orgs/${orgId}?include_archived=${includeArchived}`) })
  const d = org.data
  const role = d?.organisation?.role
  const canManage = ['owner', 'admin'].includes(role ?? '')
  return <>
    <div className="detail-titlebar">
      <div className="crumb"><Link to="/">Overview</Link><span>/</span><b>{d?.organisation?.name ?? 'Organisation'}</b></div>
      <span className="role-chip">{role}</span>
    </div>
    <nav className="section-tabs">
      <NavLink to={`/orgs/${orgId}`} end className={({ isActive }) => `section-tab ${isActive ? 'selected' : ''}`}>Projects</NavLink>
      {canManage && <NavLink to={`/orgs/${orgId}/members`} className={({ isActive }) => `section-tab ${isActive ? 'selected' : ''}`}>Members &amp; invites</NavLink>}
      {['owner', 'admin', 'auditor'].includes(role ?? '') && <NavLink to={`/orgs/${orgId}/audit`} className={({ isActive }) => `section-tab ${isActive ? 'selected' : ''}`}>Audit log</NavLink>}
      {canManage && <NavLink to={`/orgs/${orgId}/settings`} className={({ isActive }) => `section-tab ${isActive ? 'selected' : ''}`}>Settings</NavLink>}
    </nav>
    {section === 'members' ? <Members id={orgId} owner={role === 'owner'} />
      : section === 'audit' ? <OrgAudit id={orgId} />
        : section === 'settings' ? <OrgSettings id={orgId} name={d?.organisation?.name ?? ''} role={role} />
          : <>
            <div className="page-heading">
              <div>
                <div className="eyebrow">ORGANISATION WORKSPACE</div>
                <h1>{d?.organisation?.name ?? 'Projects'}</h1>
                <p>Manage projects, teams, and access for this organisation.</p>
              </div>
              <div className="heading-actions">
                <label className="toggle-line"><input type="checkbox" checked={includeArchived} onChange={(e) => setIncludeArchived(e.target.checked)} /> Show archived</label>
                <button className="danger-button" onClick={() => { if (window.confirm('Leave this organisation?')) leave.mutate() }} disabled={leave.isPending}>Leave organisation</button>
              </div>
            </div>
            {leave.isError && <p className="error">{(leave.error as Error).message}</p>}
            <OrgPanel
              title="Projects"
              action={canManage && <NewProject org={{ organisation: { id: orgId, name: d?.organisation?.name }, role }} />}
            >
              <Table headers={['Project', 'Environment', 'Status', 'Description', '']}>
                {(d?.projects ?? []).map((p: Bag) => <tr key={p.id}>
                  <td><Link className="text-link" to={`/projects/${p.id}`}>{p.name}</Link></td>
                  <td>{p.environment}</td>
                  <td>{p.archived ? 'Archived' : p.status}</td>
                  <td>{p.description || '—'}</td>
                  <td><Link className="quiet-button" to={`/projects/${p.id}/settings`}>Manage</Link></td>
                </tr>)}
              </Table>
              {org.isPending && <p className="loading-state">Loading projects…</p>}
              {org.isError && <p className="error">{org.error.message}</p>}
              {!org.isPending && !d?.projects?.length && <p className="empty-text">No projects in this organisation.</p>}
            </OrgPanel>
          </>}
  </>
}
