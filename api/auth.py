from typing import Optional

from fastapi import Depends, Header, HTTPException
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from api.deps import get_db
from db.keys import verify_key


def get_tenant(x_api_key: Optional[str] = Header(default=None),
               db: Session = Depends(get_db)) -> str:
    """Return the tenant that owns this API key, or reject the request."""
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    try:
        tenant_id = verify_key(db, x_api_key)
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication service unavailable")
    if tenant_id is None:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    return tenant_id
