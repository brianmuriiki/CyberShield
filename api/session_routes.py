"""Your own login sessions: list them and sign out the others."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.deps import get_db
from api.session_auth import CurrentUser, current_user
from db.users import aware, list_active_sessions, revoke_other_sessions, revoke_own_session

router = APIRouter(prefix="/auth")


def view(row, current_id: int) -> dict:
    return {"id": row.id, "current": row.id == current_id,
            "created_at": aware(row.created_at).isoformat(),
            "last_seen_at": aware(row.last_seen_at).isoformat(),
            "expires_at": aware(row.expires_at).isoformat(),
            "ip": row.ip, "user_agent": row.user_agent}


@router.get("/sessions")
def my_sessions(user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    rows = list_active_sessions(db, user.id)
    return {"sessions": [view(r, user.session_id) for r in rows]}


@router.post("/sessions/revoke-others")
def end_other_sessions(user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    return {"ended": revoke_other_sessions(db, user.id, user.session_id)}


@router.delete("/sessions/{session_id}")
def end_session(session_id: int, user: CurrentUser = Depends(current_user),
                db: Session = Depends(get_db)):
    if session_id == user.session_id:
        raise HTTPException(status_code=409, detail="This is your current session: use logout")
    if not revoke_own_session(db, user.id, session_id):
        raise HTTPException(status_code=404, detail="Session not found")
    return {"ended": True}
