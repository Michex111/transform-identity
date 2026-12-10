"""Connected-app (OAuth grant) management schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ConnectedAppResponse(BaseModel):
    id: str
    client_id: str
    client_name: str
    scopes: list[str]
    status: str
    resource: str | None = None
    created_at: datetime
    last_used_at: datetime | None = None
    paused_at: datetime | None = None
    revoked_at: datetime | None = None


class ConnectedAppListResponse(BaseModel):
    apps: list[ConnectedAppResponse]


class UpdateConnectedAppRequest(BaseModel):
    status: Literal["ACTIVE", "PAUSED", "REVOKED"] = Field(
        description="PAUSED suspends access; REVOKED is terminal and requires re-consent."
    )
