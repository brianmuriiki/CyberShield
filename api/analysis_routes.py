"""Project analysis, organisation overview and account overview (all read-only)."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.deps import get_db
from api.session_auth import (READ_ROLES, CurrentUser, OrgContext, ProjectContext,
                              current_user, org_access, project_access)
from core.response.engine import engine
from db import analytics
from db.accounts import list_projects, list_user_orgs
from db.keys import list_keys
from db.models import Organisation

router = APIRouter()
read_org = org_access(*READ_ROLES)
read_project = project_access(*READ_ROLES)
MAX_ORGS = 50


def _inputs(db: Session, projects: list):
    keys, state = {}, {}
    for p in projects:
        keys[p.id] = sum(1 for k in list_keys(db, p.id) if not k["revoked"])
        state[p.id] = (len(engine.pending(p.id)), len(engine.active(p.id)))
    return keys, state


def build_overview(db: Session, org) -> dict:
    projects = list_projects(db, org.id)
    keys, state = _inputs(db, projects)
    return analytics.organisation_overview(db, org, projects, keys, state)


@router.get("/projects/{project_id}/analysis")
def analysis(days: int = Query(7, ge=1, le=analytics.MAX_DAYS),
             ctx: ProjectContext = Depends(read_project), db: Session = Depends(get_db)):
    result = analytics.project_analysis(db, ctx.project_id, days)
    sources = result["top_sources"]
    # How many of your other projects in this organisation the same addresses hit.
    peers = list_projects(db, ctx.org_id)
    others = [p for p in peers if p.id != ctx.project_id]
    hits = {}
    if others and sources:
        for row in analytics.shared_attackers(db, peers, days):
            hits[row["source_ip"]] = len(row["projects"])
    for source in sources:
        source["projects_hit"] = hits.get(source["source_ip"], 1)
    keys, _ = _inputs(db, [p for p in peers if p.id == ctx.project_id])
    result["health"] = {"active_keys": keys.get(ctx.project_id, 0)}
    return result


@router.get("/orgs/{org_id}/overview")
def organisation_overview(ctx: OrgContext = Depends(read_org), db: Session = Depends(get_db)):
    return build_overview(db, db.get(Organisation, ctx.org_id))


@router.get("/overview")
def account_overview(user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    organisations, attention = [], []
    totals = {"organisations": 0, "projects": 0, "alerts_24h": 0, "alerts_7d": 0,
              "events_24h": 0, "pending_approvals": 0, "active_restrictions": 0}
    for org, membership in list_user_orgs(db, user.id)[:MAX_ORGS]:
        view = build_overview(db, org)
        view["role"] = membership.role
        organisations.append(view)
        attention.extend(view["attention"])
        totals["organisations"] += 1
        for key, value in view["totals"].items():
            totals[key] += value
    attention.sort(key=lambda a: (analytics.SEVERITY[a["severity"]], a["org_name"],
                                  a["project_name"], a["kind"]))
    return {"totals": totals, "attention": attention, "organisations": organisations}
