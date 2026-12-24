import { useEffect, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import { Link, NavLink, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { get, post, request } from '../api'

type Bag = Record<string, any>
const tabs = [
  ['overview', 'Overview'],
  ['analytics', 'Analytics'],
  ['alerts', 'Alerts'],
  ['models', 'Detection models'],
  ['protection', 'Policies'],
  ['integrations', 'Integrations'],
  ['audit', 'Audit log'],
  ['settings', 'Settings'],
]

function useProjectData<T>(id: string, path: string) {
  return useQuery({ queryKey: ['project', id, path], queryFn: () => get<T>(`/projects/${id}/${path}`) })
}

function Panel({ title, description, children, action }: { title: string; description?: string; children: ReactNode; action?: ReactNode }) {
  return <section className="panel detail-panel">
    <div className="panel-heading"><div><h2>{title}</h2>{description && <p>{description}</p>}</div>{action}</div>
    {children}
  </section>
}

function MetricBox({ title, value, caption }: { title: string; value: ReactNode; caption: string }) {
  return <div className="metric-card compact-metric"><span>{title}</span><b>{value}</b><small>{caption}</small></div>
}

function Failure({ error, retry }: { error: Error; retry: () => void }) {
  return <div className="page-error"><b>Couldn’t load this section</b><p>{error.message}</p><button onClick={retry}>Try again</button></div>
}

function Table({ headers, children }: { headers: string[]; children: ReactNode }) {
  return <div className="table-scroll"><table><thead><tr>{headers.map((h) => <th key={h}>{h}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
}

const STATUS_META: Record<string, { label: string; tone: string }> = {
  connected: { label: 'Healthy', tone: 'status-good' },
  idle: { label: 'Idle', tone: 'status-warn' },
  silent: { label: 'Silent', tone: 'status-danger' },
  waiting: { label: 'Waiting for events', tone: 'status-warn' },
  no_key: { label: 'No API key', tone: 'status-danger' },
}

function OverviewTab({ id }: { id: string }) {
  const summary = useProjectData<Bag>(id, 'summary?hours=24')
  const project = useQuery({ queryKey: ['project-info', id], queryFn: () => get<Bag>(`/projects/${id}`) })
  if (summary.isPending || project.isPending) return <div className="loading-state">Loading project…</div>
  if (summary.isError) return <Failure error={summary.error} retry={() => void summary.refetch()} />
  if (project.isError) return <Failure error={project.error} retry={() => void project.refetch()} />
  const s = summary.data!
  const p = project.data?.project ?? {}
  const status = p.archived
    ? { label: 'Archived', tone: 'status-warn' }
    : STATUS_META[s.status] ?? { label: 'Monitoring', tone: 'status-warn' }
  return <>
    <div className="page-heading">
      <div>
        <div className="eyebrow">PROJECT WORKSPACE · {p.environment ?? 'PROJECT'}</div>
        <h1>{p.name ?? 'Project overview'}</h1>
        <p>{p.description || 'Live security signals and response activity for this project.'}</p>
      </div>
      <span className={`status-pill ${status.tone}`}><i/> {status.label}</span>
    </div>
    <div className="metrics-grid">
      <MetricBox title="Events analyzed" value={s.events_total ?? 0} caption="Last 24 hours" />
      <MetricBox title="Security alerts" value={s.alerts_total ?? 0} caption="Across all severity levels" />
      <MetricBox title="Active restrictions" value={s.active_restrictions ?? 0} caption="Currently in effect" />
      <MetricBox title="Pending approvals" value={s.pending_approvals ?? 0} caption={s.approval_required ? 'Approval mode is on' : 'No approval required'} />
    </div>
    <div className="two-column">
      <Panel title="Alert severity" description="Alerts recorded during the last 24 hours">
        <div className="severity-bars">
          {['high', 'medium', 'low'].map((level) => {
            const n = s.alerts_by_level?.[level] ?? 0
            const max = Math.max(1, ...Object.values(s.alerts_by_level ?? {}).map(Number))
            return <div className="severity-bar-row" key={level}>
              <span>{level}</span>
              <div><i className={`bar-${level}`} style={{ width: `${Math.max(n ? 5 : 0, (n / max) * 100)}%` }} /></div>
              <b>{n}</b>
            </div>
          })}
        </div>
      </Panel>
      <Panel title="Top sources" description="Sources generating the most alerts">
        <div className="source-list">
          {s.top_sources?.length
            ? s.top_sources.map((x: Bag) => <div className="source-row" key={x.source_ip}><code>{x.source_ip}</code><span>{x.alerts} alerts</span></div>)
            : <p className="empty-text">No alert sources in this window.</p>}
        </div>
      </Panel>
    </div>
    <Panel title="Recent activity" description="Open the alert queue to review individual detections" action={<Link className="text-link" to={`/projects/${id}/alerts`}>View alerts ↗</Link>}>
      <p className="empty-text">
        {s.alerts_total
          ? `${s.alerts_total} alerts detected in this window. Select Alerts to inspect detections and their explanations.`
          : s.last_event_at
            ? `Last event received ${new Date(s.last_event_at).toLocaleString()}. No alerts raised in this window.`
            : s.active_keys
              ? 'Waiting for the first event from an API key.'
              : 'No API key yet. Open Integrations to generate one and start sending events.'}
      </p>
    </Panel>
  </>
}

function AnalyticsTab({ id }: { id: string }) {
  const [days, setDays] = useState('7')
  const q = useQuery({ queryKey: ['analysis', id, days], queryFn: () => get<Bag>(`/projects/${id}/analysis?days=${days}`) })
  if (q.isPending) return <div className="loading-state">Loading analysis…</div>
  if (q.isError) return <Failure error={q.error} retry={() => void q.refetch()} />
  const d = q.data!
  const totals = d.totals ?? {}
  return <>
    <div className="page-heading">
      <div><div className="eyebrow">PROJECT INTELLIGENCE</div><h1>Traffic analysis</h1><p>Detection trends, source activity, and system health.</p></div>
      <select className="period-select" value={days} onChange={(e) => setDays(e.target.value)}>
        <option value="1">Last 24 hours</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option>
      </select>
    </div>
    <div className="metrics-grid">
      <MetricBox title="Events analyzed" value={totals.events ?? 0} caption={`Last ${days} days`} />
      <MetricBox title="Alerts" value={totals.alerts ?? 0} caption={`Last ${days} days`} />
      <MetricBox title="Active API keys" value={d.health?.active_keys ?? 0} caption="Ready to receive events" />
      <MetricBox title="Top source IPs" value={d.top_sources?.length ?? 0} caption="Across your organization" />
    </div>
    <div className="two-column">
      <Panel title="Top source addresses" description="Source addresses ranked by alert volume">
        <Table headers={['Source IP', 'Alerts', 'Peak risk']}>
          {(d.top_sources ?? []).map((s: Bag) => <tr key={s.source_ip}><td><code>{s.source_ip}</code></td><td>{s.alerts}</td><td>{s.max_risk ?? 0}%</td></tr>)}
        </Table>
        {!d.top_sources?.length && <p className="empty-text">No source data for this period.</p>}
      </Panel>
      <Panel title="Alert breakdown" description="Detection severity and model mix">
        <div className="kv-grid">
          {Object.entries(totals.alerts_by_level ?? {}).map(([k, v]) => <div key={k}><span>{k} alerts</span><b>{String(v)}</b></div>)}
          {Object.entries(totals.alerts_by_detector ?? {}).map(([k, v]) => <div key={k}><span>{k}</span><b>{String(v)}</b></div>)}
        </div>
        {!Object.keys(totals.alerts_by_level ?? {}).length && !Object.keys(totals.alerts_by_detector ?? {}).length && <p className="empty-text">No alert breakdown for this period.</p>}
      </Panel>
    </div>
    <Panel title="Detection breakdown" description="Model and detection signals for this project">
      <div className="kv-grid">
        {Object.entries(d).filter(([k]) => !['top_sources', 'shared_attackers'].includes(k)).map(([k, v]) =>
          <div key={k}><span>{k.replaceAll('_', ' ')}</span><b>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</b></div>)}
      </div>
    </Panel>
  </>
}

function ModelsTab({ id }: { id: string }) {
  const health = useQuery({ queryKey: ['health'], queryFn: () => get<Bag>('/health'), retry: 1 })
  const analysis = useQuery({ queryKey: ['analysis', id, '7'], queryFn: () => get<Bag>(`/projects/${id}/analysis?days=7`) })
  const settings = useProjectData<Bag>(id, 'settings')
  if (analysis.isPending || settings.isPending) return <div className="loading-state">Loading detection models…</div>
  if (analysis.isError) return <Failure error={analysis.error} retry={() => void analysis.refetch()} />
  if (settings.isError) return <Failure error={settings.error} retry={() => void settings.refetch()} />
  const detectors: Bag = analysis.data?.totals?.alerts_by_detector ?? {}
  const networkVersion = health.data?.model_version ?? 'randomforest_v1'
  const thresholds = settings.data?.thresholds ?? {}
  const networkThresholds = thresholds.network_model ?? {}
  const models = [
    {
      id: networkVersion,
      name: 'Network threat classifier',
      kind: 'Supervised model',
      input: '41 NSL-KDD connection features',
      description: 'Scores incoming network feature records and maps the probability to a graduated response.',
      alerts: Number(detectors[networkVersion] ?? 0),
      threshold: `Rate limit from ${networkThresholds.rate_limit_from ?? '—'}% · block from ${networkThresholds.block_from ?? '—'}%`,
    },
    {
      id: 'login_rules_v1',
      name: 'Login anomaly rules',
      kind: 'Rule-based detector',
      input: 'Login outcomes, failure counts, and username spread',
      description: 'Detects brute-force and password-spraying patterns across a sliding window.',
      alerts: Number(detectors.login_rules_v1 ?? 0),
      threshold: `Login rate limit from ${thresholds.login_rules?.rate_limit_from ?? '—'}% · block from ${thresholds.login_rules?.block_from ?? '—'}%`,
    },
  ]
  return <>
    <div className="page-heading">
      <div><div className="eyebrow">DETECTION ENGINE</div><h1>Detection models</h1><p>Models and rules producing risk scores for this project.</p></div>
      <span className={`status-pill ${health.data?.status === 'degraded' ? 'status-warn' : 'status-good'}`}><i/> {health.data?.status === 'degraded' ? 'Degraded' : 'Models available'}</span>
    </div>
    <div className="metrics-grid">
      <MetricBox title="Network model" value={networkVersion} caption="Active registry version" />
      <MetricBox title="Detectors" value={models.length} caption="Network and login" />
      <MetricBox title="Alerts · 7 days" value={analysis.data?.totals?.alerts ?? 0} caption="Scored detections" />
      <MetricBox title="Model input" value="41" caption="NSL-KDD features" />
    </div>
    <Panel title="Active detectors" description="Each alert records which detector produced it">
      <Table headers={['Detector ID', 'Model', 'Type', 'Input', 'Alerts · 7d', 'Thresholds']}>
        {models.map((model) => <tr key={model.id}>
          <td><code>{model.id}</code></td>
          <td><b>{model.name}</b><small>{model.description}</small></td>
          <td>{model.kind}</td>
          <td>{model.input}</td>
          <td>{model.alerts}</td>
          <td>{model.threshold}</td>
        </tr>)}
      </Table>
    </Panel>
    <Panel title="Decision thresholds" description="Risk boundaries applied before the response engine">
      <div className="kv-grid">
        <div><span>Network rate limit from</span><b>{networkThresholds.rate_limit_from ?? '—'}%</b></div>
        <div><span>Network block from</span><b>{networkThresholds.block_from ?? '—'}%</b></div>
        <div><span>Login rate limit from</span><b>{thresholds.login_rules?.rate_limit_from ?? '—'}%</b></div>
        <div><span>Login block from</span><b>{thresholds.login_rules?.block_from ?? '—'}%</b></div>
        <div><span>Block minutes</span><b>{thresholds.block_minutes ?? '—'}</b></div>
        <div><span>Rate limit minutes</span><b>{thresholds.rate_limit_minutes ?? '—'}</b></div>
      </div>
    </Panel>
  </>
}

function AlertsTab({ id }: { id: string }) {
  const PAGE_SIZE = 10
  const [level, setLevel] = useState('')
  const [state, setState] = useState('')
  const [ip, setIp] = useState('')
  const [offset, setOffset] = useState(0)
  const [selected, setSelected] = useState<number | null>(null)
  const query = useQuery({
    queryKey: ['alerts', id, level, state, ip, offset],
    queryFn: () => get<Bag>(`/projects/${id}/alerts?limit=${PAGE_SIZE}&offset=${offset}${level ? `&level=${level}` : ''}${state ? `&state=${encodeURIComponent(state)}` : ''}${ip ? `&source_ip=${encodeURIComponent(ip)}` : ''}`),
  })
  const detail = useQuery({ queryKey: ['alert-detail', id, selected], queryFn: () => get<Bag>(`/projects/${id}/alerts/${selected}`), enabled: selected !== null })
  if (query.isPending) return <div className="loading-state">Loading alerts…</div>
  if (query.isError) return <Failure error={query.error} retry={() => void query.refetch()} />
  const total = Number(query.data?.total ?? 0)
  return <>
    <div className="page-heading">
      <div><div className="eyebrow">DETECTION CENTER</div><h1>Alerts</h1><p>Investigate detections, risk scores, and recommended actions.</p></div>
      <span className="count-badge">{total} total</span>
    </div>
    <Panel title="Alert queue" description="Newest detections first" action={
      <div className="filter-row">
        <select value={level} onChange={(e) => { setLevel(e.target.value); setOffset(0) }}><option value="">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
        <input placeholder="Filter state" value={state} onChange={(e) => { setState(e.target.value); setOffset(0) }} />
        <input placeholder="Filter source IP" value={ip} onChange={(e) => { setIp(e.target.value); setOffset(0) }} />
      </div>
    }>
      <Table headers={['Severity', 'Source', 'Detector', 'Risk', 'Action', 'State', 'Time', '']}>
        {(query.data?.alerts ?? []).map((a: Bag) => <tr key={a.id}>
          <td><span className={`severity-tag ${a.level}`}>{a.level}</span></td>
          <td><code>{a.source_ip}</code></td>
          <td>{a.detector}</td>
          <td>{a.risk_score ?? 0}%</td>
          <td>{a.applied_action || a.recommended_action}</td>
          <td>{a.state}</td>
          <td>{new Date(a.created_at).toLocaleString()}</td>
          <td><button className="quiet-button" onClick={() => setSelected(selected === a.id ? null : a.id)}>{selected === a.id ? 'Close' : 'Details'}</button></td>
        </tr>)}
      </Table>
      {!query.data?.alerts?.length && <p className="empty-text">No alerts match these filters.</p>}
      <div className="table-pagination">
        <span>Showing {total ? offset + 1 : 0}–{Math.min(offset + PAGE_SIZE, total)} of {total} alerts</span>
        <div>
          <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>Previous</button>
          <span>{Math.floor(offset / PAGE_SIZE) + 1}</span>
          <button disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>Next</button>
        </div>
      </div>
    </Panel>
    {selected !== null && <Panel title={`Alert #${selected}`} description="Detection details and explanation">
      {detail.isPending ? <p className="loading-state">Loading alert detail…</p>
        : detail.isError ? <p className="error">{detail.error.message}</p>
          : <div className="alert-detail">
              <p>{detail.data?.explanation || 'No explanation was recorded for this alert.'}</p>
              <div className="kv-grid">
                {Object.entries(detail.data ?? {}).filter(([k]) => !['reasons', 'explanation'].includes(k)).map(([k, v]) =>
                  <div key={k}><span>{k.replaceAll('_', ' ')}</span><b>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</b></div>)}
              </div>
              <div className="reason-list"><b>Detection reasons</b>{(detail.data?.reasons ?? []).map((reason: string, i: number) => <span key={`${i}-${reason}`}>{reason}</span>)}</div>
            </div>}
    </Panel>}
  </>
}

function ProtectionTab({ id, role }: { id: string; role?: string }) {
  const canManage = ['owner', 'admin'].includes(role ?? '')
  const qc = useQueryClient()
  const base = `/projects/${id}`
  const protection = useProjectData<Bag>(id, 'protection')
  const settings = useProjectData<Bag>(id, 'settings')
  const approvals = useProjectData<Bag>(id, 'approvals')
  const blocks = useProjectData<Bag>(id, 'blocks')
  const allow = useProjectData<Bag>(id, 'allowlist')
  const [cidr, setCidr] = useState('')
  const [notice, setNotice] = useState('')
  const mutate = useMutation({
    mutationFn: ({ path, body }: { path: string; body: Bag }) => post(`${base}/${path}`, body),
    onSuccess: async () => { setNotice('Changes saved.'); await qc.invalidateQueries({ queryKey: ['project', id] }) },
  })
  const saveMode = useMutation({
    mutationFn: (mode: string) => request('PUT', `${base}/protection`, { mode }),
    onSuccess: async () => { setNotice('Protection mode updated.'); await qc.invalidateQueries({ queryKey: ['project', id] }) },
  })
  const add = useMutation({
    mutationFn: () => post(`${base}/allowlist`, { cidr }),
    onSuccess: async () => { setCidr(''); await qc.invalidateQueries({ queryKey: ['project', id, 'allowlist'] }) },
  })
  const remove = useMutation({
    mutationFn: (value: string) => post(`${base}/allowlist/remove`, { cidr: value }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['project', id, 'allowlist'] }),
  })
  const operate = (path: string, body: Bag) => mutate.mutate({ path, body })
  if (protection.isPending || settings.isPending || approvals.isPending || blocks.isPending || allow.isPending) {
    return <div className="loading-state">Loading protection controls…</div>
  }
  const failed = protection.error ?? settings.error ?? approvals.error ?? blocks.error ?? allow.error
  if (failed) return <Failure error={failed as Error} retry={() => void qc.invalidateQueries({ queryKey: ['project', id] })} />
  const p = protection.data!
  const enforceMode = (p.modes ?? []).find((m: Bag) => m.id === 'enforce')
  const med = settings.data?.thresholds?.network_model?.rate_limit_from ?? 20
  const high = settings.data?.thresholds?.network_model?.block_from ?? 80
  const actionError = (mutate.error ?? saveMode.error ?? add.error ?? remove.error) as Error | null
  return <>
    <div className="page-heading">
      <div><div className="eyebrow">RESPONSE CONTROLS</div><h1>Policies</h1><p>Set response behavior and manage live restrictions and approvals.</p></div>
      <span className="status-pill status-warn"><i/> {p.mode} mode</span>
    </div>
    {notice && <div className="success-note">✓ {notice}</div>}
    {actionError && <p className="error">{actionError.message}</p>}
    {p.readiness && <div className="readiness-strip">
      <b>Enforcement readiness</b>
      <span>{p.readiness.events_received} events</span>
      <span>{p.readiness.days_of_data} days of data</span>
      <span>{p.readiness.alerts_last_30_days} alerts in 30 days</span>
      <span>{p.readiness.approvals_decided} approvals decided</span>
    </div>}
    {p.enforcement_gate && !p.enforcement_gate.ready && <div className="readiness-strip">
      <b>Real enforcement gate</b>
      <span>{p.enforcement_gate.missing?.join(' · ') || 'Waiting for adapter verification'}</span>
    </div>}
    <div className="policy-top-grid">
      <Panel title="Graduated response" description="Risk thresholds currently configured for this project">
        <div className="policy-scale-labels"><span>Low risk</span><span>Medium risk</span><span>High risk</span><span>Critical</span></div>
        <div className="policy-spectrum"><i style={{ flex: med }} /><i style={{ flex: Math.max(high - med, 1) }} /><i style={{ flex: Math.max(100 - high, 1) }} /></div>
        <div className="policy-scale-points"><span>0</span><span>{med}</span><span>{high}</span><span>100</span></div>
        <div className="policy-rules">
          <div><span className="policy-range low">0–{med - 1}</span><span><b>Log &amp; monitor</b><small>Record activity without impacting traffic.</small></span><span className="policy-rule-icon">⚙</span></div>
          <div><span className="policy-range medium">{med}–{high - 1}</span><span><b>Rate limit</b><small>Reduce request rate while activity is reviewed.</small></span><span className="policy-rule-icon">⚙</span></div>
          <div><span className="policy-range high">{high}–100</span><span><b>{p.mode === 'approve' ? 'Request approval' : 'Temporary block'}</b><small>{p.mode === 'approve' ? 'Ask an owner or admin to review the block.' : p.mode === 'enforce' ? 'Block the source for real through the configured adapter.' : 'Block source in simulation; real enforcement is off.'}</small></span><span className="policy-rule-icon">⚙</span></div>
        </div>
      </Panel>
      <Panel title="Safety controls" description="Always evaluated before response">
        <div className="safety-control-row">
          <span className="safety-control-icon blue">⌁</span>
          <span><b>Simulation mode</b><small>Record actions without enforcing them</small></span>
          <input type="checkbox" checked={p.mode === 'simulate' || p.mode === 'approve'} disabled={!canManage || saveMode.isPending || p.mode === 'approve' || p.mode === 'enforce'} onChange={(e) => saveMode.mutate(e.target.checked ? 'simulate' : 'observe')} />
        </div>
        <div className="safety-control-row">
          <span className="safety-control-icon violet">♙</span>
          <span><b>Human approval</b><small>Require review before high risk blocks</small></span>
          <input type="checkbox" checked={!!approvals.data?.approval_required} disabled={!canManage || mutate.isPending} onChange={(e) => operate('approvals/setting', { required: e.target.checked })} />
        </div>
        <div className="safety-control-row">
          <span className="safety-control-icon red">⬡</span>
          <span><b>Live enforcement</b><small>{p.mode === 'enforce' ? 'Real blocking is active' : p.enforcement_available ? 'Ready to enable real blocking' : (enforceMode?.reason ?? 'Unavailable until enforcement adapters are verified')}</small></span>
          <input type="checkbox" checked={p.mode === 'enforce'} disabled={!canManage || !p.enforcement_available || saveMode.isPending} onChange={(e) => saveMode.mutate(e.target.checked ? 'enforce' : 'simulate')} />
        </div>
      </Panel>
    </div>
    <Panel title="Protection mode" description="Choose how CyberShield responds to detected threats">
      <div className="mode-grid">
        {p.modes?.map((m: Bag) => <button key={m.id} className={`mode-card ${p.mode === m.id ? 'mode-selected' : ''}`} disabled={!m.available || saveMode.isPending || !canManage} onClick={() => saveMode.mutate(m.id)}>
          <span className="mode-check">{p.mode === m.id ? '●' : '○'}</span><b>{m.label}</b><small>{m.description}</small>{!m.available && <em>{m.reason}</em>}
        </button>)}
      </div>
    </Panel>
    <div className="two-column">
      <Panel title="Pending approvals" description={`Approval required: ${approvals.data?.approval_required ? 'On' : 'Off'}`}>
        <Table headers={['System', 'Source IP', 'Reason', 'Requested', 'Actions']}>
          {(approvals.data?.pending ?? []).map((a: Bag) => <tr key={`${a.system_id}-${a.source_ip}`}>
            <td>{a.system_id}</td><td><code>{a.source_ip}</code></td><td>{a.reason ?? 'Block request'}</td>
            <td>{a.requested_at ? new Date(a.requested_at).toLocaleString() : '—'}</td>
            <td className="table-actions">
              <button disabled={!canManage || mutate.isPending} onClick={() => operate('approvals/approve', { system_id: a.system_id, source_ip: a.source_ip })}>Approve</button>
              <button className="danger-button" disabled={!canManage || mutate.isPending} onClick={() => operate('approvals/reject', { system_id: a.system_id, source_ip: a.source_ip })}>Reject</button>
            </td>
          </tr>)}
        </Table>
        {!approvals.data?.pending?.length && <p className="empty-text">No approvals waiting.</p>}
      </Panel>
      <Panel title="Active restrictions" description={`${blocks.data?.active?.length ?? 0} sources currently restricted`}>
        <Table headers={['System', 'Source IP', 'Until', 'Action']}>
          {(blocks.data?.active ?? []).map((b: Bag, i: number) => <tr key={`${b.system_id}-${b.source_ip}-${i}`}>
            <td>{b.system_id}</td><td><code>{b.source_ip}</code></td>
            <td>{b.expires_at ? new Date(b.expires_at).toLocaleString() : '—'}</td>
            <td><button className="quiet-button" disabled={!canManage || mutate.isPending} onClick={() => operate('blocks/unblock', { system_id: b.system_id, source_ip: b.source_ip })}>Unblock</button></td>
          </tr>)}
        </Table>
        {!blocks.data?.active?.length && <p className="empty-text">No active restrictions.</p>}
      </Panel>
    </div>
    <Panel title="Allowlist" description="Allowlisted addresses are excluded from automated restrictions">
      <form className="filter-row" onSubmit={(e: FormEvent) => { e.preventDefault(); add.mutate() }}>
        <input aria-label="CIDR" placeholder="IP address or CIDR range" disabled={!canManage} value={cidr} onChange={(e) => setCidr(e.target.value)} required />
        <button disabled={add.isPending || !canManage}>Add address</button>
      </form>
      <div className="chip-list">
        {(allow.data?.allowlist ?? []).map((item: any) => {
          const value = typeof item === 'string' ? item : item.cidr
          return <span className="allow-chip" key={value}>
            <code>{value}</code>
            <button disabled={!canManage || remove.isPending} onClick={() => remove.mutate(value)}>×</button>
          </span>
        })}
      </div>
    </Panel>
  </>
}

function IntegrationsTab({ id, role }: { id: string; role?: string }) {
  const qc = useQueryClient()
  const systems = useProjectData<Bag>(id, 'integrations')
  const [system, setSystem] = useState('')
  const [createdSystem, setCreatedSystem] = useState('')
  const [newKey, setNewKey] = useState('')
  const [copied, setCopied] = useState(false)
  const create = useMutation({
    mutationFn: () => post<Bag>(`/projects/${id}/api-keys`, { system_id: system }),
    onSuccess: async (d) => {
      setNewKey(d.key)
      setCreatedSystem(d.system_id || system)
      setCopied(false)
      setSystem('')
      await qc.invalidateQueries({ queryKey: ['project', id, 'integrations'] })
    },
  })
  const revoke = useMutation({
    mutationFn: (keyId: number) => post(`/projects/${id}/api-keys/${keyId}/revoke`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['project', id, 'integrations'] }),
  })
  if (systems.isPending) return <div className="loading-state">Loading integrations…</div>
  if (systems.isError) return <Failure error={systems.error} retry={() => void systems.refetch()} />
  const d = systems.data!
  const apiBase = `${window.location.origin}/api`
  const keyForExample = newKey || '<API_KEY>'
  const systemForExample = system || createdSystem || 'web-api'
  const loginExample = `curl -X POST ${apiBase}/analyze/login \\\n  -H "Content-Type: application/json" \\\n  -H "X-API-Key: ${keyForExample}" \\\n  -d '{"system_id":"${systemForExample}","source_ip":"203.0.113.10","username":"alice","success":false}'`
  const sdkExample = `from sdk.cybershield_sdk import CyberShieldClient\nclient = CyberShieldClient("${apiBase}", "${keyForExample}", "${systemForExample}")\nclient.report_login("203.0.113.10", "alice", False)`
  return <>
    <div className="page-heading">
      <div><div className="eyebrow">EVENT INGESTION</div><h1>Integrations &amp; API keys</h1><p>Connect systems to CyberShield and monitor event delivery.</p></div>
      <span className={`status-pill ${d.setup?.first_event_received ? 'status-good' : 'status-warn'}`}><i/> {d.setup?.first_event_received ? 'Events received' : 'Setup in progress'}</span>
    </div>
    <div className="metrics-grid">
      <MetricBox title="Connected systems" value={d.systems?.filter((s: Bag) => s.status === 'connected').length ?? 0} caption="Active in the last 15 minutes" />
      <MetricBox title="Active API keys" value={d.keys?.filter((k: Bag) => !k.revoked).length ?? '—'} caption="Keys ready for use" />
      <MetricBox title="Events · 24h" value={d.systems?.reduce((sum: number, s: Bag) => sum + s.events_24h, 0) ?? 0} caption="Across all systems" />
      <MetricBox title="Enforcement" value={d.setup?.mode ?? '—'} caption={d.setup?.mode === 'enforcing' ? 'Configured adapter applies blocks' : 'Simulation records decisions only'} />
    </div>
    <Panel title="Systems" description="Each system ID maps to one integration">
      <Table headers={['System ID', 'Status', 'Events · 24h', 'Active keys', 'Last event']}>
        {(d.systems ?? []).map((s: Bag) => <tr key={s.system_id}>
          <td><b>{s.system_id}</b></td>
          <td><span className={`status-pill ${s.status === 'connected' ? 'status-good' : s.status === 'silent' || s.status === 'no_key' ? 'status-danger' : 'status-warn'}`}><i/> {s.status}</span></td>
          <td>{s.events_24h}</td><td>{s.active_keys}</td>
          <td>{s.last_event_at ? new Date(s.last_event_at).toLocaleString() : 'Never'}</td>
        </tr>)}
      </Table>
      {!d.systems?.length && <p className="empty-text">No systems yet. Create an API key to connect your first integration.</p>}
    </Panel>
    {['owner', 'admin'].includes(role ?? '') && <>
      <Panel title="API keys" description="Keys are only shown once when created">
        <form className="filter-row" onSubmit={(e: FormEvent) => { e.preventDefault(); create.mutate() }}>
          <input placeholder="System ID (e.g. web-api)" value={system} onChange={(e) => setSystem(e.target.value)} required maxLength={100} />
          <button disabled={create.isPending}>Generate key</button>
        </form>
        {newKey && <div className="secret-box">
          <b>Copy this key now. It cannot be shown again.</b>
          <code>{newKey}</code>
          <button onClick={() => { void navigator.clipboard?.writeText(newKey); setCopied(true) }}>{copied ? 'Copied' : 'Copy key'}</button>
        </div>}
        {create.isError && <p className="error">{(create.error as Error).message}</p>}
        {revoke.isError && <p className="error">{(revoke.error as Error).message}</p>}
        <Table headers={['System ID', 'Key prefix', 'Created', 'Last used', 'State', '']}>
          {(d.keys ?? []).map((k: Bag) => <tr key={k.id}>
            <td>{k.system_id}</td><td><code>{k.key_prefix}…</code></td>
            <td>{new Date(k.created_at).toLocaleDateString()}</td>
            <td>{k.last_used_at ? new Date(k.last_used_at).toLocaleString() : 'Never'}</td>
            <td>{k.revoked ? 'Revoked' : 'Active'}</td>
            <td>{!k.revoked && <button className="danger-button" disabled={revoke.isPending} onClick={() => revoke.mutate(k.id)}>Revoke</button>}</td>
          </tr>)}
        </Table>
      </Panel>
      <Panel title="Integration quickstart" description="Send events to the API with the key above">
        <div className="quickstart">
          <p>POST login attempts to <code>{apiBase}/analyze/login</code> with the key in the <code>X-API-Key</code> header:</p>
          <pre>{loginExample}</pre>
          <p>Network detections use <code>POST {apiBase}/analyze</code> with the 41 NSL-KDD feature fields in <code>features</code>.</p>
          <p>Or use the bundled Python client:</p>
          <pre>{sdkExample}</pre>
          <p className="muted">Replace <code>&lt;API_KEY&gt;</code> with the generated key. A key is shown only once; generate a new one if you lose it.</p>
        </div>
      </Panel>
    </>}
  </>
}

function AuditTab({ id }: { id: string }) {
  const q = useProjectData<Bag>(id, 'audit?limit=100')
  if (q.isPending) return <div className="loading-state">Loading audit log…</div>
  if (q.isError) return <Failure error={q.error} retry={() => void q.refetch()} />
  const rows = q.data?.entries ?? []
  return <>
    <div className="page-heading"><div><div className="eyebrow">ACCOUNTABILITY</div><h1>Project audit log</h1><p>Protection and access changes recorded for this project.</p></div></div>
    <Panel title="Recent changes" description={`${rows.length} entries`}>
      <Table headers={['Event', 'Actor', 'Details', 'Time']}>
        {rows.map((r: Bag, i: number) => <tr key={r.id ?? i}>
          <td><b>{r.event}</b></td><td>{r.actor ?? 'System'}</td>
          <td><code>{JSON.stringify(r.details ?? Object.fromEntries(Object.entries(r).filter(([k]) => !['actor', 'event', 'tenant_id', 'time'].includes(k))))}</code></td>
          <td>{(r.time ?? r.created_at) ? new Date(r.time ?? r.created_at).toLocaleString() : '—'}</td>
        </tr>)}
      </Table>
      {!rows.length && <p className="empty-text">No audit entries recorded.</p>}
    </Panel>
  </>
}

function SettingsTab({ id, role }: { id: string; role?: string }) {
  const canManage = ['owner', 'admin'].includes(role ?? '')
  const q = useProjectData<Bag>(id, 'settings')
  const notifications = useProjectData<Bag>(id, 'notifications')
  const p = useQuery({ queryKey: ['project-info', id], queryFn: () => get<Bag>(`/projects/${id}`) })
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [environment, setEnvironment] = useState('')
  const [description, setDescription] = useState('')
  const [saved, setSaved] = useState(false)
  const project = p.data?.project ?? {}
  useEffect(() => {
    if (p.data?.project) {
      setName(p.data.project.name)
      setEnvironment(p.data.project.environment)
      setDescription(p.data.project.description ?? '')
    }
  }, [p.data])
  const notify = useMutation({
    mutationFn: (body: Bag) => request('PUT', `/projects/${id}/notifications`, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['project', id, 'notifications'] }),
  })
  const update = useMutation({
    mutationFn: () => request('PATCH', `/projects/${id}`, { name, environment, description }),
    onSuccess: async () => {
      setSaved(true)
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['project-info', id] }),
        qc.invalidateQueries({ queryKey: ['overview'] }),
      ])
    },
  })
  const archive = useMutation({
    mutationFn: () => post(`/projects/${id}/${project.archived ? 'restore' : 'archive'}`),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['project-info', id] }),
        qc.invalidateQueries({ queryKey: ['overview'] }),
      ])
    },
  })
  const remove = useMutation({
    mutationFn: () => request('DELETE', `/projects/${id}`),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['overview'] })
      navigate('/')
    },
  })
  if (q.isPending || p.isPending || notifications.isPending) return <div className="loading-state">Loading project settings…</div>
  if (q.isError) return <Failure error={q.error} retry={() => void q.refetch()} />
  if (p.isError) return <Failure error={p.error} retry={() => void p.refetch()} />
  if (notifications.isError) return <Failure error={notifications.error} retry={() => void notifications.refetch()} />
  return <>
    <div className="page-heading"><div><div className="eyebrow">PROJECT CONFIGURATION</div><h1>Settings</h1><p>Project metadata, detection thresholds, and operational limits.</p></div></div>
    <Panel title="Project details" description="Manage the name and environment shown across your workspace">
      <form className="settings-form" onSubmit={(e: FormEvent) => { e.preventDefault(); setSaved(false); update.mutate() }}>
        <label>Project name<input value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} /></label>
        <label>Environment<select value={environment || 'production'} onChange={(e) => setEnvironment(e.target.value)}><option>production</option><option>staging</option><option>development</option></select></label>
        <label>Description<textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={3} maxLength={500} /></label>
        {canManage && <button disabled={update.isPending}>Save changes</button>}
        {saved && <span className="success-inline">Saved</span>}
        {update.isError && <p className="error">{(update.error as Error).message}</p>}
      </form>
    </Panel>
    <div className="two-column">
      <Panel title="Detection thresholds" description="Active model decision boundaries">
        <div className="kv-grid">
          {Object.entries(q.data?.thresholds ?? {}).map(([k, v]) => <div key={k}><span>{k.replaceAll('_', ' ')}</span><b>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</b></div>)}
        </div>
      </Panel>
      <Panel title="Operational limits" description="Current project-level service settings">
        <div className="kv-grid">
          {Object.entries({ protection: q.data?.protection?.level, mode: q.data?.protection?.mode, retention: q.data?.retention, limits: q.data?.limits, approvals: q.data?.approvals }).map(([k, v]) =>
            <div key={k}><span>{k.replaceAll('_', ' ')}</span><b>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</b></div>)}
        </div>
      </Panel>
    </div>
    <Panel title="Notifications" description={notifications.data?.recipients ? `Email notifications go to ${notifications.data.recipients}.` : 'Configure project alert emails'}>
      <div className="notification-options">
        <label><span><b>Pending approvals</b><small>Email owners and admins when a block needs approval.</small></span><input type="checkbox" checked={notifications.data?.pending_approvals ?? true} disabled={!canManage || notify.isPending} onChange={(e) => notify.mutate({ pending_approvals: e.target.checked })} /></label>
        <label><span><b>New blocks</b><small>Email owners and admins when a new restriction is recorded.</small></span><input type="checkbox" checked={notifications.data?.blocks ?? true} disabled={!canManage || notify.isPending} onChange={(e) => notify.mutate({ blocks: e.target.checked })} /></label>
      </div>
      <p className="muted">At most one email per notification type every {notifications.data?.max_one_email_per_kind_every_minutes ?? 15} minutes.</p>
      {notify.isError && <p className="error">{(notify.error as Error).message}</p>}
    </Panel>
    <Panel title="Project lifecycle" description="Archived projects stop appearing in the active project list">
      <p className="muted">{project.archived ? 'This project is archived. Restore it to resume normal access, or delete it permanently.' : 'Archive this project when it is no longer in use.'}</p>
      {canManage && <button className={project.archived ? '' : 'danger-button'} disabled={archive.isPending} onClick={() => archive.mutate()}>{project.archived ? 'Restore project' : 'Archive project'}</button>}
      {archive.isError && <p className="error">{(archive.error as Error).message}</p>}
      {project.archived && role === 'owner' && <>
        <button className="danger-button" style={{ marginLeft: 8 }} disabled={remove.isPending} onClick={() => { if (window.confirm('Permanently delete this archived project and all of its events, alerts, and keys? This cannot be undone.')) remove.mutate() }}>Delete project</button>
        {remove.isError && <p className="error">{(remove.error as Error).message}</p>}
      </>}
    </Panel>
  </>
}

export function ProjectPage() {
  const { projectId = '', section = 'overview' } = useParams()
  const info = useQuery({ queryKey: ['project-info', projectId], queryFn: () => get<Bag>(`/projects/${projectId}`) })
  const name = info.data?.project?.name ?? 'Project'
  const role = info.data?.project?.role
  return <>
    <div className="detail-titlebar">
      <div className="crumb"><Link to="/">Overview</Link><span>/</span><b>{name}</b></div>
      <span className="project-id">ID · {projectId.slice(0, 12)}</span>
    </div>
    <nav className="section-tabs">
      {tabs.filter(([path]) => path !== 'audit' || ['owner', 'admin', 'auditor'].includes(role ?? '')).map(([path, label]) =>
        <NavLink key={path} end={path === 'overview'} to={path === 'overview' ? `/projects/${projectId}` : `/projects/${projectId}/${path}`} className={({ isActive }) => `section-tab ${isActive ? 'selected' : ''}`}>{label}</NavLink>)}
    </nav>
    <div className="tab-content">
      {section === 'analytics' ? <AnalyticsTab id={projectId} />
        : section === 'models' ? <ModelsTab id={projectId} />
          : section === 'alerts' ? <AlertsTab id={projectId} />
            : section === 'protection' || section === 'responses' ? <ProtectionTab id={projectId} role={role} />
              : section === 'integrations' ? <IntegrationsTab id={projectId} role={role} />
                : section === 'audit' ? <AuditTab id={projectId} />
                  : section === 'settings' ? <SettingsTab id={projectId} role={role} />
                    : <OverviewTab id={projectId} />}
    </div>
  </>
}
