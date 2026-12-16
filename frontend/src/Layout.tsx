import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link, Navigate, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { get } from './api'
import type { AccountOverview } from './types'
import { useAuth } from './auth'
import { useTheme } from './theme'

export function RequireAuth() {
  const { state, refresh } = useAuth()
  const location = useLocation()
  if (state.status === 'loading') return <p className="page muted">Loading…</p>
  if (state.status === 'unavailable') return <main className="narrow"><div className="card"><h1>CyberShield is not reachable</h1><p className="muted">The server did not answer. Check that it is running, then try again.</p><button onClick={() => void refresh()}>Try again</button></div></main>
  if (state.status === 'anonymous') return <Navigate to="/login" replace state={{ from: location.pathname }} />
  return <Outlet />
}

export function Layout() {
  const { state, logout } = useAuth()
  const { theme, toggleTheme } = useTheme()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [orgId, setOrgId] = useState('')
  const [search, setSearch] = useState('')
  const location = useLocation()
  const navigate = useNavigate()
  const overview = useQuery({ queryKey: ['overview'], queryFn: () => get<AccountOverview>('/overview') })
  const health = useQuery({ queryKey: ['health'], queryFn: () => get<{status:string;model_version:string;redis:string}>('/health'), refetchInterval: 30000, retry: 1 })
  if (state.status !== 'ready') return null
  const user = state.me.user
  const organisations = overview.data?.organisations ?? []
  const activeOrg = organisations.find((org) => org.organisation.id === orgId) ?? organisations[0]
  const activeProject = activeOrg?.projects[0]
  const projectPath = (section: string) => activeProject ? `/projects/${activeProject.project_id}/${section}` : '/'
  const orgPath = activeOrg ? `/orgs/${activeOrg.organisation.id}` : '/'
  const crumb = location.pathname === '/' ? 'Overview' : location.pathname.split('/').filter(Boolean).at(-1)?.replaceAll('-', ' ') ?? 'Overview'
  function submitSearch(event: FormEvent<HTMLFormElement>) { event.preventDefault(); navigate(`/alerts${search.trim() ? `?q=${encodeURIComponent(search.trim())}` : ''}`); setMobileOpen(false) }
  return <div className="app-shell reference-shell">
    <aside className={`sidebar reference-sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
      <Link to="/" className="brand reference-brand"><span className="brand-mark"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5 20 5.7v5.8c0 5.1-3.4 8.7-8 10.2-4.6-1.5-8-5.1-8-10.2V5.7l8-3.2Z"/><path d="m8.4 11.8 2.3 2.3 4.9-5"/></svg></span><span>CyberShield</span></Link>
      <label className="workspace-select"><span className="workspace-avatar">{activeOrg?.organisation.name.slice(0,2).toUpperCase() ?? 'CS'}</span><span className="workspace-copy"><b>{activeOrg?.organisation.name ?? 'Your workspace'}</b><small>Enterprise workspace</small></span><select aria-label="Select organisation" value={activeOrg?.organisation.id ?? ''} onChange={(e) => setOrgId(e.target.value)}><option value="" disabled>Select</option>{organisations.map((org)=><option key={org.organisation.id} value={org.organisation.id}>{org.organisation.name}</option>)}</select><span className="workspace-chevron">⌄</span></label>
      <nav className="reference-nav">
        <div className="nav-label">MONITOR</div>
        <NavLink to="/" end className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">▦</span>Overview</NavLink>
        <NavLink to="/alerts" className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">⚠</span>Alerts{overview.data?.totals.alerts_24h ? <span className="nav-count">{overview.data.totals.alerts_24h}</span>:null}</NavLink>
        <NavLink to={projectPath('analytics')} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">▥</span>Attack analytics</NavLink>
        <div className="nav-label nav-spaced">PROTECT</div>
        <NavLink to={orgPath} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">▤</span>Protected systems</NavLink>
        {activeOrg?.projects.map((project)=><NavLink key={project.project_id} to={`/projects/${project.project_id}`} className={({isActive})=>`nav-link nested-project ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><i className={`project-status-dot ${project.status==='connected'?'healthy':project.status==='silent'?'warning':''}`}/>{project.name}</NavLink>)}
        <NavLink to={projectPath('protection')} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">⬡</span>Active responses{overview.data?.totals.active_restrictions ? <span className="nav-count">{overview.data.totals.active_restrictions}</span>:null}</NavLink>
        <NavLink to={projectPath('integrations')} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">♧</span>Integrations</NavLink>
        <NavLink to={projectPath('protection')} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">⚙</span>Policies</NavLink>
        <div className="nav-label nav-spaced">INTELLIGENCE</div>
        <NavLink to={projectPath('settings')} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">◉</span>Detection models</NavLink>
        <NavLink to={projectPath('analytics')} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">◷</span>Reports</NavLink>
        <div className="nav-label nav-spaced">WORKSPACE</div>
        {['owner','admin','auditor'].includes(activeOrg?.role??'')&&<NavLink to={activeOrg ? `/orgs/${activeOrg.organisation.id}/audit` : '/'} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">◴</span>Audit log</NavLink>}
        {['owner','admin'].includes(activeOrg?.role??'')&&<NavLink to={activeOrg ? `/orgs/${activeOrg.organisation.id}/members` : '/account'} className={({isActive})=>`nav-link ${isActive?'active':''}`} onClick={()=>setMobileOpen(false)}><span className="nav-icon">♙</span>Administration</NavLink>}
      </nav>
      <div className="sidebar-bottom reference-sidebar-bottom"><div className="protection-status-card"><span className="protection-status-icon">⬡</span><span><b>{health.data?.status==='degraded'?'Check system health':'Monitoring active'}</b><small>{overview.data?.totals.projects ?? 0} systems · {overview.data?.totals.active_restrictions ?? 0} active responses</small></span><i className={health.data?.status==='degraded'?'health-dot degraded':'health-dot'}/></div><div className="sidebar-utilities"><Link to="/account">Account settings</Link><button className="theme-toggle" onClick={toggleTheme} aria-label={`Switch to ${theme==='light'?'dark':'light'} mode`}><span>{theme==='light'?'☾':'☼'}</span>{theme==='light'?'Dark mode':'Light mode'}</button></div><button className="sidebar-signout" onClick={()=>void logout().catch(()=>undefined)}>Sign out <span>↗</span></button></div>
    </aside>
    <div className="main-column reference-main"><header className="topbar reference-topbar"><button className="mobile-menu icon-button" onClick={()=>setMobileOpen((v)=>!v)} aria-label="Toggle navigation">☰</button><div className="reference-crumb"><Link to="/">CyberShield</Link><span>›</span><b>{crumb}</b></div><form className="global-search" onSubmit={submitSearch}><span>⌕</span><input value={search} onChange={(e)=>setSearch(e.target.value)} placeholder="Search alerts, IPs, systems…" aria-label="Search alerts, IPs, and systems"/><kbd>⌘ K</kbd></form><Link className="top-icon-button" to="/alerts" aria-label="Open alerts">♧<i/></Link><Link className="top-avatar reference-avatar" to="/account">{(user.name||user.email).slice(0,2).toUpperCase()}</Link></header><main className="content reference-content"><Outlet /></main></div>
  </div>
}
