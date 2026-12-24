import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { get } from '../api'
import { csvCell } from '../csv'

type AlertRow = {
  id: number
  event_id: string
  source_ip: string
  system_id: string
  detector: string
  risk_score: number
  level: string
  recommended_action: string
  applied_action: string | null
  state: string
  reasons: string[]
  explanation: string
  created_at: string
  project_id: string
  project_name: string
  org_id: string
  org_name: string
  category: string
}
type AlertPage = {
  total: number
  limit: number
  offset: number
  alerts: AlertRow[]
  counts: Record<string, number>
}
const titleCase = (value: string) => value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase())
const PAGE_SIZE = 10
const EXPORT_PAGE_SIZE = 200

function category(alert: AlertRow) { if (alert.category) return alert.category; if (['pending_approval', 'would_apply', 'downgraded_block_cap'].includes(alert.state)) return 'attention'; if (['applied', 'restriction_in_force', 'already_active'].includes(alert.state)) return 'responding'; return 'monitored' }
function responseLabel(alert: AlertRow) { return alert.applied_action === 'temp_block' ? 'Temporary block' : alert.applied_action === 'rate_limit' ? 'Rate limited' : titleCase(alert.applied_action || alert.recommended_action || 'Logged') }
function riskTone(level: string) { return level === 'high' ? 'risk-high' : level === 'medium' ? 'risk-medium' : 'risk-low' }

export function AlertCenterPage() {
  const [params, setParams] = useSearchParams()
  const qParam = params.get('q') ?? ''
  const [tab, setTab] = useState('all')
  const [filter, setFilter] = useState(qParam)
  const [level, setLevel] = useState('')
  const [offset, setOffset] = useState(0)
  const [exporting, setExporting] = useState(false)

  useEffect(() => {
    setFilter(qParam)
    setOffset(0)
  }, [qParam])

  const queryString = (limit: number, pageOffset: number) => {
    const search = new URLSearchParams({ limit: String(limit), offset: String(pageOffset), category: tab })
    if (qParam.trim()) search.set('q', qParam.trim())
    if (level) search.set('level', level)
    return search.toString()
  }
  const alertsQuery = useQuery<AlertPage>({
    queryKey: ['global-alerts', qParam.trim(), level, tab, offset],
    queryFn: () => get<AlertPage>(`/alerts?${queryString(PAGE_SIZE, offset)}`),
  })

  const rows = alertsQuery.data?.alerts ?? []
  const total = Number(alertsQuery.data?.total ?? 0)
  const counts = alertsQuery.data?.counts ?? { all: 0, attention: 0, responding: 0, monitored: 0 }
  const countFor = (name: string) => Number(counts[name] ?? 0)

  function updateFilter(value: string) {
    setFilter(value)
    setParams(value ? { q: value } : {}, { replace: true })
    setOffset(0)
  }
  async function exportCsv() {
    setExporting(true)
    try {
      const all: AlertRow[] = []
      let pageOffset = 0
      for (;;) {
        const result = await get<AlertPage>(`/alerts?${queryString(EXPORT_PAGE_SIZE, pageOffset)}`)
        const page = result.alerts ?? []
        all.push(...page)
        pageOffset += page.length
        if (page.length === 0 || pageOffset >= result.total) break
      }
      const csv = [
        ['Alert', 'Threat', 'Source', 'Project', 'Risk', 'Response', 'State', 'Created'],
        ...all.map((a) => [
          a.id, a.detector, a.source_ip, a.project_name, a.risk_score,
          responseLabel(a), a.state, a.created_at,
        ]),
      ].map((row) => row.map(csvCell).join(',')).join('\n')
      const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }))
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = 'cybershield-alerts.csv'
      anchor.click()
      URL.revokeObjectURL(url)
    } finally {
      setExporting(false)
    }
  }

  if (alertsQuery.isPending) return <div className="loading-state">Loading alert center…</div>
  if (alertsQuery.isError) return <div className="page-error"><b>Couldn’t load alerts</b><p>{alertsQuery.error.message}</p><button onClick={() => void alertsQuery.refetch()}>Try again</button></div>

  return <>
    <div className="ref-page-heading">
      <div><div className="reference-crumbline">CyberShield <span>›</span> Command Center</div><h1>Alerts</h1></div>
      <div className="alert-heading-actions"><p>Investigate and respond to threats across every protected system.</p><button className="outline-button" onClick={() => void exportCsv()} disabled={!total || exporting}>↓ <span>Export CSV</span></button></div>
    </div>
    <div className="alert-tabs">
      <button className={tab === 'all' ? 'selected' : ''} onClick={() => { setTab('all'); setOffset(0) }}>All alerts <b>{countFor('all')}</b></button>
      <button className={tab === 'attention' ? 'selected' : ''} onClick={() => { setTab('attention'); setOffset(0) }}>Requires attention <b>{countFor('attention')}</b></button>
      <button className={tab === 'responding' ? 'selected' : ''} onClick={() => { setTab('responding'); setOffset(0) }}>Responding <b>{countFor('responding')}</b></button>
      <button className={tab === 'monitored' ? 'selected' : ''} onClick={() => { setTab('monitored'); setOffset(0) }}>Monitored <b>{countFor('monitored')}</b></button>
    </div>
    <section className="reference-panel alert-table-panel">
      <div className="alert-table-toolbar">
        <label className="alert-search"><span>⌕</span><input value={filter} onChange={(e) => updateFilter(e.target.value)} placeholder="Search alert ID, IP, project, or attack…"/><kbd>⌘ K</kbd></label>
        <label className="filter-select">Severity <select value={level} onChange={(e) => { setLevel(e.target.value); setOffset(0) }}><option value="">All levels</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>
        <select className="sort-select" value="newest"><option value="newest">Newest first</option></select>
      </div>
      <div className="reference-table-scroll">
        <table className="reference-table">
          <thead><tr><th>Threat</th><th>Source &amp; target</th><th>Risk</th><th>Response</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {rows.map((alert) => <tr key={`${alert.project_id}-${alert.id}`}>
              <td><div className="threat-cell"><i className={`threat-dot ${alert.level}`}/><div><b>{titleCase(alert.detector || alert.event_id || 'Security detection')}</b><small>ALT-{alert.id} · {new Date(alert.created_at).toLocaleString()}</small></div></div></td>
              <td><div className="source-target"><b>{alert.source_ip}</b><small>{alert.org_name} → {alert.project_name} · {alert.system_id}</small></div></td>
              <td><div className="risk-cell"><b className={riskTone(alert.level)}>{alert.risk_score}</b><span>{titleCase(alert.level)}</span></div></td>
              <td><span className={`response-pill ${alert.applied_action === 'temp_block' ? 'response-block' : alert.applied_action === 'rate_limit' ? 'response-limit' : ''}`}>{responseLabel(alert)}</span></td>
              <td><span className={`state-pill state-${category(alert)}`}>{titleCase(alert.state || 'Logged')}</span></td>
              <td><Link className="table-chevron" to={`/projects/${alert.project_id}/alerts`} title="View project alert details">›</Link></td>
            </tr>)}
          </tbody>
        </table>
        {rows.length === 0 && <div className="reference-empty">No alerts match your filters.</div>}
      </div>
      <div className="table-pagination">
        <span>Showing {total ? offset + 1 : 0}–{Math.min(offset + PAGE_SIZE, total)} of {total} alerts</span>
        <div>
          <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>Previous</button>
          <span>{Math.floor(offset / PAGE_SIZE) + 1}</span>
          <button disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>Next</button>
        </div>
      </div>
    </section>
  </>
}
