export type Role = 'owner' | 'admin' | 'analyst' | 'auditor'

export interface User {
  id: number
  email: string
  name: string
  email_verified: boolean
}

export interface Membership {
  org_id: string
  org_name: string
  role: Role
}

export interface Me {
  user: User
  memberships: Membership[]
}

export interface Trend {
  direction: 'up' | 'down' | 'flat' | 'new'
  change_pct: number | null
}

export interface ProjectCard {
  project_id: string
  name: string
  environment: string
  status: string
  alerts_24h: number
  alerts_7d: number
  events_24h: number
  trend: Trend
  last_event_at: string | null
  active_restrictions: number
  pending_approvals: number
  active_keys: number
}

export interface AttentionItem {
  org_id: string
  org_name: string
  project_id: string
  project_name: string
  severity: 'critical' | 'warning' | 'info'
  kind: string
  message: string
}

export interface Totals {
  projects: number
  alerts_24h: number
  alerts_7d: number
  events_24h: number
  pending_approvals: number
  active_restrictions: number
}

export interface SharedAttacker {
  source_ip: string
  total_alerts: number
  projects: { project_id: string; name: string; alerts: number }[]
}

export interface OrgOverview {
  organisation: { id: string; name: string }
  role: Role
  totals: Totals
  projects: ProjectCard[]
  attention: AttentionItem[]
  shared_attackers: SharedAttacker[]
}

export interface AccountOverview {
  totals: Totals & { organisations: number }
  attention: AttentionItem[]
  organisations: OrgOverview[]
}
