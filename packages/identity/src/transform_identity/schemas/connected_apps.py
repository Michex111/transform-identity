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
    # Resource-level policy, owned by transform and joined by ``grant_id``.
    # Included so the settings screen can render the same fields it did before
    # the split; absent binding reads as the fail-closed default.
    folder_access: str = "ALL"
    folder_id: str | None = None
    folder_name: str | None = None
    history_scope: str = "AGENT"


class ConnectedAppListResponse(BaseModel):
    apps: list[ConnectedAppResponse]


class UpdateConnectedAppRequest(BaseModel):
    """Partial update of a connected app.

    ``status`` is optional so the old SPA's permission/folder edit (which sends
    scope and folder fields only) stays valid; every field is optional and an
    absent field leaves the stored value unchanged.
    """

    status: Literal["ACTIVE", "PAUSED", "REVOKED"] | None = Field(
        default=None,
        description="PAUSED suspends access; REVOKED is terminal and requires re-consent.",
    )
    scopes: list[str] | None = None
    folder_access: Literal["ALL", "FOLDER"] | None = None
    folder_id: str | None = Field(default=None, max_length=64)
    history_scope: Literal["AGENT", "ALL"] | None = None
