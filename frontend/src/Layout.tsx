import { useEffect, useRef, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import { Link, Navigate, NavLink, Outlet, useLocation, useNavigate, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { get } from './api'
import type { AccountOverview } from './types'
import { useAuth } from './auth'
import { useTheme } from './theme'

type IconName = 'overview' | 'alerts' | 'systems' | 'project' | 'protection' | 'integrations' | 'analytics' | 'audit' | 'admin' | 'account' | 'bell' | 'search' | 'collapse' | 'menu' | 'sun' | 'moon'

function Icon({ name }: { name: IconName }) {
  const paths: Record<IconName, ReactNode> = {
    overview: <><rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/></>,
    alerts: <><path d="m12 3 9 16H3L12 3Z"/><path d="M12 9v4m0 3h.01"/></>,
    systems: <><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.01M7 17h.01"/></>,
    project: <><rect x="4" y="4" width="16" height="16" rx="3"/><path d="M8 9h8M8 13h5M8 17h3"/></>,
    protection: <><path d="M12 3 20 6v5.7c0 4.5-3.2 7.8-8 9.3-4.8-1.5-8-4.8-8-9.3V6l8-3Z"/><path d="m9 12 2 2 4-4"/></>,
    integrations: <><path d="M8 3v6m8-6v6M6 9h12v3a6 6 0 0 1-12 0V9Zm6 9v3"/></>,
    analytics: <><path d="M4 19V5m0 14h17"/><path d="m7 15 4-4 3 2 5-6"/></>,
    audit: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
    admin: <><path d="M16 21v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2"/><circle cx="9.5" cy="7" r="4"/><path d="M20 8v6m-3-3h6"/></>,
    account: <><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></>,
    bell: <><path d="M18 9a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/></>,
    search: <><circle cx="10.8" cy="10.8" r="6.8"/><path d="m16 16 4.5 4.5"/></>,
    collapse: <><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16m5-11 3 3-3 3"/></>,
    menu: <><path d="M4 6h16M4 12h16M4 18h16"/></>,
    sun: <><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2m10-10h-2M4 12H2m17.1-7.1-1.4 1.4M6.3 17.7l-1.4 1.4m14.2 0-1.4-1.4M6.3 6.3 4.9 4.9"/></>,
    moon: <path d="M20.4 15.2A8.5 8.5 0 0 1 8.8 3.6 8.8 8.8 0 1 0 20.4 15.2Z"/>,
  }
  return <svg className="ui-icon" viewBox="0 0 24 24" aria-hidden="true">{paths[name]}</svg>
}

function NavItem({ to, icon, label, onClick, end = false, count, className = '' }: {
  to: string; icon?: IconName; label: string; onClick: () => void; end?: boolean; count?: number; className?: string
}) {
  return <NavLink to={to} end={end} title={label} className={({ isActive }) => `nav-link ${className} ${isActive ? 'active' : ''}`} onClick={onClick}>
    {icon ? <span className="nav-icon"><Icon name={icon}/></span> : <i className="project-status-dot"/>}
    <span className="nav-text">{label}</span>
    {count ? <span className="nav-count">{count}</span> : null}
  </NavLink>
}

export function RequireAuth() {
  const { state, refresh } = useAuth()
  const location = useLocation()
  if (state.status === 'loading') return <p className="page muted">Loading…</p>
  if (state.status === 'unavailable') return <main className="narrow"><div className="card"><h1>CyberShield is not reachable</h1><p className="muted">The server did not answer. Check that it is running, then try again.</p><button onClick={() => void refresh()}>Try again</button></div></main>
  if (state.status === 'anonymous') return <Navigate to="/login" replace state={{ from: location.pathname + location.search + location.hash }} />
  return <Outlet />
}

export function Layout() {
  const { state, logout } = useAuth()
  const { theme, toggleTheme } = useTheme()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [collapsed, setCollapsed] = useState(false)
  const [search, setSearch] = useState('')
  const searchRef = useRef<HTMLInputElement>(null)
  const location = useLocation()
  const navigate = useNavigate()
  const route = useParams<{ orgId?: string; projectId?: string; section?: string }>()
  const overview = useQuery({ queryKey: ['overview'], queryFn: () => get<AccountOverview>('/overview') })
  const health = useQuery({ queryKey: ['health'], queryFn: () => get<{ status: string; model_version: string; redis: string }>('/health'), refetchInterval: 30000, retry: 1 })

  useEffect(() => {
    function focusSearch(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        searchRef.current?.focus()
      }
    }
    window.addEventListener('keydown', focusSearch)
    return () => window.removeEventListener('keydown', focusSearch)
  }, [])

  if (state.status !== 'ready') return null
  const user = state.me.user
  const organisations = overview.data?.organisations ?? []
  const projectOrg = route.projectId
    ? organisations.find((org) => org.projects.some((project) => project.project_id === route.projectId))
    : undefined
  const activeOrg = organisations.find((org) => org.organisation.id === route.orgId)
    ?? projectOrg
    ?? organisations[0]
  const activeProject = activeOrg?.projects.find((project) => project.project_id === route.projectId)
    ?? organisations.flatMap((org) => org.projects).find((project) => project.project_id === route.projectId)
    ?? activeOrg?.projects[0]
  const projectPath = (section: string) => activeProject ? `/projects/${activeProject.project_id}/${section}` : '/'
  const orgPath = activeOrg ? `/orgs/${activeOrg.organisation.id}` : '/'
  const pageTitle = location.pathname === '/'
    ? 'Command Center'
    : location.pathname === '/alerts'
      ? 'Security monitoring'
      : location.pathname === '/reports'
        ? 'Reports'
      : location.pathname === '/account'
        ? 'Account'
        : route.projectId
          ? `${activeProject?.name ?? 'Project'}${route.section ? ` · ${route.section.replaceAll('-', ' ')}` : ''}`
          : route.orgId
            ? `${activeOrg?.organisation.name ?? 'Workspace'}${route.section && route.section !== 'projects' ? ` · ${route.section.replaceAll('-', ' ')}` : ''}`
            : 'CyberShield'

  function submitSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    navigate(`/alerts${search.trim() ? `?q=${encodeURIComponent(search.trim())}` : ''}`)
    setMobileOpen(false)
  }
  function closeMobileNav() { setMobileOpen(false) }

  return <div className={`app-shell reference-shell ${collapsed ? 'sidebar-collapsed' : ''}`}>
    {mobileOpen && <button className="sidebar-backdrop" aria-label="Close navigation" onClick={closeMobileNav}/>}
    <aside className={`sidebar reference-sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
      <Link to="/" className="brand reference-brand" title="CyberShield">
        <span className="brand-mark"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5 20 5.7v5.8c0 5.1-3.4 8.7-8 10.2-4.6-1.5-8-5.1-8-10.2V5.7l8-3.2Z"/><path d="m8.4 11.8 2.3 2.3 4.9-5"/></svg></span>
        <span className="brand-name">CyberShield</span>
        <span className="brand-wordmark-mini">CS</span>
      </Link>

      <label className="workspace-select" title={activeOrg?.organisation.name ?? 'Select workspace'}>
        <span className="workspace-avatar">{activeOrg?.organisation.name.slice(0, 2).toUpperCase() ?? 'CS'}</span>
        <span className="workspace-copy"><b>{activeOrg?.organisation.name ?? 'Your workspace'}</b><small>{activeProject?.name ?? 'Select a project'}</small></span>
        <select aria-label="Select organisation" value={activeOrg?.organisation.id ?? ''} onChange={(event) => { const next = event.target.value; if (next) { navigate(`/orgs/${next}`); closeMobileNav() } }}>
          <option value="" disabled>Select workspace</option>
          {organisations.map((org) => <option key={org.organisation.id} value={org.organisation.id}>{org.organisation.name}</option>)}
        </select><span className="workspace-chevron">⌄</span>
      </label>

      <nav className="reference-nav" aria-label="Main navigation">
        <div className="nav-label">MONITOR</div>
        <NavItem to="/" end icon="overview" label="Overview" onClick={closeMobileNav}/>
        <NavItem to="/alerts" icon="alerts" label="Alerts" count={overview.data?.totals.alerts_24h} onClick={closeMobileNav}/>
        <NavItem to={projectPath('analytics')} icon="analytics" label="Attack analytics" onClick={closeMobileNav}/>

        <div className="nav-label nav-spaced">PROTECT</div>
        <NavItem to={orgPath} icon="systems" label="Protected systems" onClick={closeMobileNav}/>
        {activeOrg?.projects.slice(0, 5).map((project) => <NavLink key={project.project_id} to={`/projects/${project.project_id}`} end title={project.name} className={({ isActive }) => `nav-link nested-project ${isActive ? 'active' : ''}`} onClick={closeMobileNav}>
          <i className={`project-status-dot ${project.status === 'connected' ? 'healthy' : project.status === 'silent' || project.status === 'no_key' ? 'warning' : ''}`}/>
          <span className="nav-text">{project.name}</span>
        </NavLink>)}
        <NavItem to={projectPath('integrations')} icon="integrations" label="Integrations" onClick={closeMobileNav}/>
        <NavItem to={projectPath('protection')} icon="protection" label="Policies & responses" count={overview.data?.totals.active_restrictions} onClick={closeMobileNav}/>

        <div className="nav-label nav-spaced">INTELLIGENCE</div>
        <NavItem to={projectPath('models')} icon="project" label="Detection models" onClick={closeMobileNav}/>
        <NavItem to="/reports" icon="account" label="Reports" onClick={closeMobileNav}/>

        <div className="nav-label nav-spaced">WORKSPACE</div>
        {['owner', 'admin', 'auditor'].includes(activeOrg?.role ?? '') && <NavItem to={activeOrg ? `/orgs/${activeOrg.organisation.id}/audit` : '/'} icon="audit" label="Audit log" onClick={closeMobileNav}/>}
        {['owner', 'admin'].includes(activeOrg?.role ?? '') && <NavItem to={activeOrg ? `/orgs/${activeOrg.organisation.id}/members` : '/account'} icon="admin" label="Administration" onClick={closeMobileNav}/>}
      </nav>

      <div className="sidebar-bottom reference-sidebar-bottom">
        <div className="protection-status-card" title={`${overview.data?.totals.projects ?? 0} systems monitored`}>
          <span className="protection-status-icon"><Icon name="protection"/></span>
          <span className="protection-status-copy"><b>{health.data?.status === 'degraded' ? 'Review system health' : 'Monitoring active'}</b><small>{overview.data?.totals.projects ?? 0} systems · {overview.data?.totals.active_restrictions ?? 0} responses</small></span>
          <i className={health.data?.status === 'degraded' ? 'health-dot degraded' : 'health-dot'}/>
        </div>
        <div className="sidebar-utilities">
          <Link to="/account" title="Account settings"><Icon name="account"/><span className="utility-label">Account</span></Link>
          <button className="theme-toggle" onClick={toggleTheme} aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`} title={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}><Icon name={theme === 'light' ? 'moon' : 'sun'}/><span className="utility-label">{theme === 'light' ? 'Dark' : 'Light'}</span></button>
        </div>
        <button className="sidebar-signout" onClick={() => void logout().catch(() => undefined)} title="Sign out"><span className="signout-label">Sign out</span><span aria-hidden="true">↗</span></button>
      </div>
    </aside>

    <div className="main-column reference-main">
      <header className="topbar reference-topbar">
        <button className="mobile-menu icon-button" onClick={() => setMobileOpen((value) => !value)} aria-label="Toggle navigation"><Icon name="menu"/></button>
        <button className="sidebar-collapse icon-button" onClick={() => setCollapsed((value) => !value)} aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'} title={collapsed ? 'Expand navigation' : 'Collapse navigation'}><Icon name="collapse"/></button>
        <div className="reference-crumb"><Link to="/">CyberShield</Link><span>›</span><b>{pageTitle}</b></div>
        <form className="global-search" onSubmit={submitSearch} role="search"><Icon name="search"/><input ref={searchRef} value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search alerts, IPs, systems…" aria-label="Search alerts, IPs, and systems"/><kbd>⌘ K</kbd></form>
        <Link className="top-icon-button" to="/alerts" aria-label={`${overview.data?.totals.alerts_24h ?? 0} alerts`} title="Open alerts"><Icon name="bell"/>{(overview.data?.totals.alerts_24h ?? 0) > 0 && <i/>}</Link>
        <Link className="top-avatar reference-avatar" to="/account" aria-label="Account settings">{(user.name || user.email).slice(0, 2).toUpperCase()}</Link>
      </header>
      <main className="content reference-content"><Outlet/></main>
    </div>
  </div>
}
