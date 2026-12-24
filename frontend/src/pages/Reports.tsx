import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { get } from '../api'
import type { AccountOverview } from '../types'

type Bag = Record<string, any>
type ReportRow = {
  org_name: string
  project_id: string
  project_name: string
  environment: string
  status: string
  events: number
  alerts: number
  high: number
  medium: number
  low: number
  restrictions: number
  approvals: number
  last_event_at: string | null
  top_source: string
}

const STATUS: Record<string, { label: string; tone: string }> = {
  connected: { label: 'Healthy', tone: 'status-good' },
  idle: { label: 'Idle', tone: 'status-warn' },
  silent: { label: 'Silent', tone: 'status-danger' },
  waiting: { label: 'Waiting for events', tone: 'status-warn' },
  no_key: { label: 'No API key', tone: 'status-danger' },
}

export function ReportsPage() {
  const [range, setRange] = useState('168')
  const [notice, setNotice] = useState('')
  const overview = useQuery({
    queryKey: ['overview'],
    queryFn: () => get<AccountOverview>('/overview'),
  })
  const projects = useMemo(
    () => overview.data?.organisations.flatMap((org) =>
      org.projects.map((project) => ({ project, orgName: org.organisation.name }))) ?? [],
    [overview.data],
  )
  const ids = projects.map(({ project }) => project.project_id)
  const summaries = useQuery({
    queryKey: ['report-summaries', range, ids],
    enabled: ids.length > 0,
    queryFn: async () => Promise.all(projects.map(async ({ project, orgName }) => ({
      project,
      orgName,
      summary: await get<Bag>(`/projects/${project.project_id}/summary?hours=${range}`),
    }))),
  })

  const rows = useMemo<ReportRow[]>(() => (summaries.data ?? []).map(({ project, orgName, summary }) => ({
    org_name: orgName,
    project_id: project.project_id,
    project_name: project.name,
    environment: project.environment,
    status: summary.status ?? project.status,
    events: Number(summary.events_total ?? 0),
    alerts: Number(summary.alerts_total ?? 0),
    high: Number(summary.alerts_by_level?.high ?? 0),
    medium: Number(summary.alerts_by_level?.medium ?? 0),
    low: Number(summary.alerts_by_level?.low ?? 0),
    restrictions: Number(summary.active_restrictions ?? 0),
    approvals: Number(summary.pending_approvals ?? 0),
    last_event_at: summary.last_event_at ?? null,
    top_source: summary.top_sources?.[0]?.source_ip ?? '—',
  })), [summaries.data])

  const totals = rows.reduce((acc, row) => ({
    events: acc.events + row.events,
    alerts: acc.alerts + row.alerts,
    restrictions: acc.restrictions + row.restrictions,
    approvals: acc.approvals + row.approvals,
  }), { events: 0, alerts: 0, restrictions: 0, approvals: 0 })

  function exportCsv() {
    const headers = ['Organisation', 'Project', 'Environment', 'Status', 'Events', 'Alerts', 'High', 'Medium', 'Low', 'Active restrictions', 'Pending approvals', 'Top source', 'Last event']
    const csv = [headers, ...rows.map((row) => [
      row.org_name, row.project_name, row.environment, STATUS[row.status]?.label ?? row.status,
      row.events, row.alerts, row.high, row.medium, row.low, row.restrictions, row.approvals,
      row.top_source, row.last_event_at ?? 'Never',
    ])].map((line) => line.map((value) => `"${String(value ?? '').replaceAll('"', '""')}"`).join(',')).join('\n')
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }))
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = 'cybershield-security-report.csv'
    anchor.click()
    URL.revokeObjectURL(url)
    setNotice('Report downloaded.')
  }

  if (overview.isPending) return <div className="loading-state">Loading reports…</div>
  if (overview.isError) return <div className="page-error"><b>Couldn’t load your projects</b><p>{overview.error.message}</p><button onClick={() => void overview.refetch()}>Try again</button></div>

  return <>
    <div className="ref-page-heading">
      <div>
        <div className="reference-crumbline">CyberShield <span>›</span> Command Center</div>
        <h1>Reports</h1>
      </div>
      <div className="alert-heading-actions">
        <p>Security posture and activity across every protected system.</p>
        <div className="filter-row">
          <select aria-label="Report period" value={range} onChange={(event) => setRange(event.target.value)}>
            <option value="24">Last 24 hours</option>
            <option value="168">Last 7 days</option>
            <option value="720">Last 30 days</option>
          </select>
          <button className="outline-button" disabled={!rows.length} onClick={exportCsv}>↓ <span>Export CSV</span></button>
        </div>
      </div>
    </div>
    {notice && <div className="success-note">✓ {notice}<button onClick={() => setNotice('')}>×</button></div>}
    <div className="metrics-grid">
      <div className="metric-card compact-metric"><span>Events analyzed</span><b>{totals.events.toLocaleString()}</b><small>Selected period</small></div>
      <div className="metric-card compact-metric"><span>Security alerts</span><b>{totals.alerts.toLocaleString()}</b><small>Selected period</small></div>
      <div className="metric-card compact-metric"><span>Active restrictions</span><b>{totals.restrictions.toLocaleString()}</b><small>Currently in effect</small></div>
      <div className="metric-card compact-metric"><span>Pending approvals</span><b>{totals.approvals.toLocaleString()}</b><small>Awaiting human review</small></div>
    </div>
    <section className="reference-panel">
      <div className="reference-panel-heading">
        <div><h2>Project security report</h2><p>{rows.length} protected {rows.length === 1 ? 'system' : 'systems'}</p></div>
      </div>
      {summaries.isPending
        ? <p className="loading-state">Building report…</p>
        : summaries.isError
          ? <div className="page-error"><b>Couldn’t build the report</b><p>{summaries.error.message}</p><button onClick={() => void summaries.refetch()}>Try again</button></div>
          : <>
              <div className="reference-table-scroll">
                <table className="reference-table">
                  <thead><tr><th>Project</th><th>Organisation</th><th>Status</th><th>Events</th><th>Alerts</th><th>Severity mix</th><th>Restrictions</th><th>Approvals</th><th>Top source</th><th></th></tr></thead>
                  <tbody>
                    {rows.map((row) => {
                      const status = STATUS[row.status] ?? { label: row.status, tone: 'status-warn' }
                      return <tr key={row.project_id}>
                        <td><b>{row.project_name}</b><small>{row.environment}</small></td>
                        <td>{row.org_name}</td>
                        <td><span className={`status-pill ${status.tone}`}><i/> {status.label}</span></td>
                        <td>{row.events.toLocaleString()}</td>
                        <td><b>{row.alerts.toLocaleString()}</b></td>
                        <td>{row.high} high · {row.medium} med · {row.low} low</td>
                        <td>{row.restrictions}</td>
                        <td>{row.approvals}</td>
                        <td><code>{row.top_source}</code></td>
                        <td><Link className="text-link" to={`/projects/${row.project_id}/analytics`}>Open analytics ↗</Link></td>
                      </tr>
                    })}
                  </tbody>
                </table>
              </div>
              {!rows.length && <p className="empty-text">No projects to report on yet.</p>}
            </>}
    </section>
  </>
}
