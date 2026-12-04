import ipaddress
import uuid
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class AnalyzeRequest(BaseModel):
    """What a customer's system sends to CyberShield."""
    system_id: str = Field(min_length=1, max_length=100)
    source_ip: str
    event_type: Literal["network_flow"] = "network_flow"
    timestamp: Optional[datetime] = None
    features: dict[str, Any]

    @field_validator("source_ip")
    @classmethod
    def must_be_valid_ip(cls, value: str) -> str:
        ipaddress.ip_address(value)  # raises ValueError if not a real IP
        return value


class UnifiedEvent(BaseModel):
    """The standard format used inside CyberShield (schema version 1)."""
    schema_version: int = 1
    event_id: str = Field(default_factory=lambda: f"evt_{uuid.uuid4().hex[:12]}")
    tenant_id: str
    system_id: str
    source: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_ip: str
    event_type: str
    details: dict[str, Any]


class LoginRequest(BaseModel):
    """A login attempt reported by a customer's system. Never send passwords."""
    system_id: str = Field(min_length=1, max_length=100)
    source_ip: str
    username: str = Field(min_length=1, max_length=200)
    success: bool

    @field_validator("source_ip")
    @classmethod
    def must_be_valid_ip(cls, value: str) -> str:
        ipaddress.ip_address(value)
        return value


class LoginRequest(BaseModel):
    """A login attempt reported by a customer's system. Never send passwords."""
    system_id: str = Field(min_length=1, max_length=100)
    source_ip: str
    username: str = Field(min_length=1, max_length=200)
    success: bool

    @field_validator("source_ip")
    @classmethod
    def must_be_valid_ip(cls, value: str) -> str:
        ipaddress.ip_address(value)
        return value
