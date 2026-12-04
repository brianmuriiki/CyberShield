import secrets
from typing import Optional

from fastapi import Header, HTTPException

# DEVELOPMENT ONLY. Never use this key in a real deployment.
DEV_KEYS = {"dev-key-123": "demo_tenant"}


def get_tenant(x_api_key: Optional[str] = Header(default=None)) -> str:
    """Return the tenant that owns this API key, or reject the request."""
    if x_api_key:
        for key, tenant in DEV_KEYS.items():
            if secrets.compare_digest(key.encode(), x_api_key.encode()):
                return tenant
    raise HTTPException(status_code=401, detail="Invalid or missing API key")
