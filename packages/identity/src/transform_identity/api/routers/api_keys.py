"""API-key management endpoints (SPA)."""

from __future__ import annotations

from fastapi import APIRouter, status

from transform_identity.api.deps import CurrentUser, DBSession
from transform_identity.api.errors import api_error
from transform_identity.schemas.api_keys import (
    APIKeyCreateRequest,
    APIKeyCreateResponse,
    APIKeyListItem,
    APIKeyListResponse,
)
from transform_identity.security.api_keys import display_prefix
from transform_identity.services import api_keys

router = APIRouter(prefix="/api/v1/api-keys", tags=["api-keys"])


def _to_list_item(key) -> APIKeyListItem:
    return APIKeyListItem(
        id=key.id,
        name=key.name,
        prefix=display_prefix(key.key_prefix),
        status=key.status,
        created_at=key.created_at,
        last_used_at=key.last_used_at,
        expires_at=key.expires_at,
    )


@router.post("", response_model=APIKeyCreateResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    payload: APIKeyCreateRequest, current_user: CurrentUser, db: DBSession
) -> APIKeyCreateResponse:
    plaintext, key = await api_keys.create_api_key(
        db,
        user_id=current_user.id,
        name=payload.name,
        expires_in_days=payload.expires_in_days,
        rate_limit_per_minute=payload.rate_limit_per_minute or 100,
    )
    return APIKeyCreateResponse(
        id=key.id,
        name=key.name,
        key=plaintext,
        prefix=display_prefix(key.key_prefix),
        created_at=key.created_at,
        expires_at=key.expires_at,
    )


@router.get("", response_model=APIKeyListResponse)
async def list_api_keys(current_user: CurrentUser, db: DBSession) -> APIKeyListResponse:
    keys = await api_keys.list_api_keys(db, current_user.id)
    return APIKeyListResponse(keys=[_to_list_item(key) for key in keys])


@router.delete("/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(key_id: str, current_user: CurrentUser, db: DBSession) -> None:
    key = await api_keys.revoke_api_key(db, key_id, current_user.id)
    if key is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "NOT_FOUND", "API key not found")
