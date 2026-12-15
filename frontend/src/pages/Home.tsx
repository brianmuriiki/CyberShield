import { useState } from 'react'
import type { FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { get, post } from '../api'
import type { AccountOverview, AttentionItem, OrgOverview, ProjectCard } from '../types'

const STATUS: Record<string, { label: string; tone: string }> = {
  connected: { label: 'Connected', tone: 'ok' },
  idle: { label: 'Idle', tone: 'info' },
  silent: { label: 'Silent', tone: 'bad' },
  waiting: { label: 'Waiting for events', tone: 'warn' },
  no_key: { label: 'No API key', tone: 'warn' },
}
const TONE: Record<string, string> = { critical: 'bad', warning: 'warn', info: 'info' }
const ENVIRONMENTS = ['production', 'staging', 'development']

function trendText(card: ProjectCard): string {
  const { direction, change_pct } = card.trend
  if (direction === 'new') return 'new activity'
  if (direction === 'flat') return 'steady'
  return `${direction === 'up' ? '↑' : '↓'} ${Math.abs(change_pct ?? 0)}%`
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="card stat">
      <b>{value}</b>
      <span className="muted">{label}</span>
    </div>
  )
}

function AttentionList({ items }: { items: AttentionItem[] }) {
  if (items.length === 0) return <p className="muted">Nothing needs your attention right now.</p>
  return (
    <ul className="plain">
      {items.map((item) => (
        <li key={`${item.project_id}-${item.kind}`}>
          <span className={`badge ${TONE[item.severity] ?? 'info'}`}>{item.severity}</span>{' '}
          <b>{item.org_name} / {item.project_name}</b>: {item.message}
        </li>
      ))}
    </ul>
  )
}

function ProjectItem({ card }: { card: ProjectCard }) {
  const status = STATUS[card.status] ?? { label: card.status, tone: 'info' }
  return (
    <div className="card">
      <h3>{card.name}</h3>
      <p>
        <span className={`badge ${status.tone}`}>{status.label}</span>{' '}
        <span className="muted">{card.environment}</span>
      </p>
      <p>
        <b>{card.alerts_24h}</b> alerts today · <b>{card.alerts_7d}</b> this week ({trendText(card)})
      </p>
      <p className="muted">
        {card.active_restrictions} restricted · {card.pending_approvals} awaiting approval
      </p>
    </div>
  )
}

function NewOrganisation() {
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const create = useMutation({
    mutationFn: (value: string) => post('/orgs', { name: value }),
    onSuccess: async () => {
      setName('')
      await queryClient.invalidateQueries({ queryKey: ['overview'] })
    },
  })
  function submit(event: FormEvent) {
    event.preventDefault()
    create.mutate(name)
  }
  return (
    <form className="card" onSubmit={submit}>
      <h3>Create an organisation</h3>
      <p className="muted">An organisation is your company or team. It owns projects and has members.</p>
      <div className="row">
        <div>
          <label htmlFor="org-name">Name</label>
          <input id="org-name" required minLength={2} maxLength={100} value={name}
                 onChange={(e) => setName(e.target.value)} />
        </div>
        <button type="submit" disabled={create.isPending}>Create</button>
      </div>
      {create.isError && <p className="error" role="alert">{create.error.message}</p>}
    </form>
  )
}

function NewProject({ orgId }: { orgId: string }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const [environment, setEnvironment] = useState('production')
  const create = useMutation({
    mutationFn: () => post(`/orgs/${orgId}/projects`, { name, environment }),
    onSuccess: async () => {
      setName('')
      await queryClient.invalidateQueries({ queryKey: ['overview'] })
    },
  })
  function submit(event: FormEvent) {
    event.preventDefault()
    create.mutate()
  }
  return (
    <form className="card" onSubmit={submit}>
      <h3>Add a project</h3>
      <p className="muted">A project is one website, API or system you want to protect.</p>
      <div className="row">
        <div>
          <label htmlFor={`project-${orgId}`}>Name</label>
          <input id={`project-${orgId}`} required minLength={2} maxLength={100} value={name}
                 onChange={(e) => setName(e.target.value)} />
        </div>
        <div>
          <label htmlFor={`env-${orgId}`}>Environment</label>
          <select id={`env-${orgId}`} value={environment} onChange={(e) => setEnvironment(e.target.value)}>
            {ENVIRONMENTS.map((env) => <option key={env} value={env}>{env}</option>)}
          </select>
        </div>
        <button type="submit" disabled={create.isPending}>Add</button>
      </div>
      {create.isError && <p className="error" role="alert">{create.error.message}</p>}
    </form>
  )
}

function OrgSection({ org }: { org: OrgOverview }) {
  const canManage = org.role === 'owner' || org.role === 'admin'
  return (
    <section>
      <h2>
        {org.organisation.name} <span className="badge info">{org.role}</span>
      </h2>
      <p className="muted">
        {org.totals.projects} projects · {org.totals.alerts_24h} alerts in the last 24 hours
      </p>
      {org.projects.length === 0 ? (
        <p className="muted">No projects yet.</p>
      ) : (
        <div className="grid wide">
          {org.projects.map((card) => <ProjectItem key={card.project_id} card={card} />)}
        </div>
      )}
      {org.shared_attackers.length > 0 && (
        <div className="card">
          <h3>Addresses attacking several projects</h3>
          <ul className="plain">
            {org.shared_attackers.map((s) => (
              <li key={s.source_ip}>
                <b>{s.source_ip}</b>: {s.projects.length} projects, {s.total_alerts} alerts (
                {s.projects.map((p) => p.name).join(', ')})
              </li>
            ))}
          </ul>
        </div>
      )}
      {canManage && <NewProject orgId={org.organisation.id} />}
    </section>
  )
}

export function HomePage() {
  const overview = useQuery({
    queryKey: ['overview'],
    queryFn: () => get<AccountOverview>('/overview'),
    refetchInterval: 30_000,
  })
  if (overview.isPending) return <p className="muted">Loading your overview…</p>
  if (overview.isError) return <p className="error" role="alert">{overview.error.message}</p>
  const data = overview.data
  if (data.organisations.length === 0) {
    return (
      <>
        <h1>Welcome to CyberShield</h1>
        <p className="muted">
          Start by creating an organisation for your company or team. Then add a project for each
          website, API or system you want to protect.
        </p>
        <NewOrganisation />
      </>
    )
  }
  const t = data.totals
  return (
    <>
      <h1>Overview</h1>
      <div className="grid">
        <Stat label="Organisations" value={t.organisations} />
        <Stat label="Projects" value={t.projects} />
        <Stat label="Alerts in 24 hours" value={t.alerts_24h} />
        <Stat label="Events in 24 hours" value={t.events_24h} />
        <Stat label="Restricted sources" value={t.active_restrictions} />
        <Stat label="Awaiting approval" value={t.pending_approvals} />
      </div>
      <section>
        <h2>Needs attention</h2>
        <AttentionList items={data.attention} />
      </section>
      {data.organisations.map((org) => <OrgSection key={org.organisation.id} org={org} />)}
      <section>
        <NewOrganisation />
      </section>
    </>
  )
}
