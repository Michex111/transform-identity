"""Internal client for resource-level policy owned by transform-api.

Identity owns the generic grant; transform owns the folder tree and history scope. These calls
are best-effort for rendering the consent screen, but the *write* is mandatory for a
folder-scoped grant: the hosted consent flow only offers folder confinement when transform is
reachable, and a failed write leaves the grant fail-closed (``FOLDER`` with no folder denies).
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from transform_identity.config import get_settings

logger = logging.getLogger(__name__)


def _headers() -> dict[str, str] | None:
    settings = get_settings()
    if settings.INTERNAL_TOKEN is None:
        return None
    return {"X-Internal-Token": settings.INTERNAL_TOKEN.get_secret_value()}


async def list_folders(user_id: int) -> list[dict[str, Any]]:
    settings = get_settings()
    headers = _headers()
    if headers is None:
        return []
    url = f"{settings.TRANSFORM_INTERNAL_BASE_URL.rstrip('/')}/internal/mcp/folders"
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(url, params={"user_id": user_id}, headers=headers)
        if response.status_code != 200:
            logger.warning("Folder list failed: status=%s", response.status_code)
            return []
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("Folder list unavailable: %s", exc)
        return []
    folders = payload.get("folders", []) if isinstance(payload, dict) else []
    return [folder for folder in folders if isinstance(folder, dict)]


async def get_grant_folder_scope(grant_id: str) -> dict[str, Any] | None:
    """The folder/history binding transform stores for ``grant_id``.

    ``None`` covers both "not bound" (404) and "transform is unavailable"; the
    caller renders the conservative default, since an unbound grant denies
    Drive access anyway.
    """
    settings = get_settings()
    headers = _headers()
    if headers is None:
        return None
    url = (
        f"{settings.TRANSFORM_INTERNAL_BASE_URL.rstrip('/')}"
        f"/internal/mcp/grants/{grant_id}/folder-scope"
    )
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(url, headers=headers)
    except httpx.HTTPError:
        return None
    if response.status_code != 200:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


async def set_grant_folder_scope(
    *,
    grant_id: str,
    user_id: int,
    folder_access: str,
    folder_id: str | None,
    history_scope: str,
) -> bool:
    settings = get_settings()
    headers = _headers()
    if headers is None:
        return False
    url = (
        f"{settings.TRANSFORM_INTERNAL_BASE_URL.rstrip('/')}"
        f"/internal/mcp/grants/{grant_id}/folder-scope"
    )
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.put(
                url,
                json={
                    "user_id": user_id,
                    "folder_access": folder_access,
                    "folder_id": folder_id,
                    "history_scope": history_scope,
                },
                headers=headers,
            )
    except httpx.HTTPError as exc:
        logger.warning("Grant folder binding failed: %s", exc)
        return False
    if response.status_code not in (200, 201, 204):
        logger.warning("Grant folder binding failed: status=%s", response.status_code)
        return False
    return True


async def delete_grant_folder_scope(grant_id: str) -> bool:
    settings = get_settings()
    headers = _headers()
    if headers is None:
        return False
    url = (
        f"{settings.TRANSFORM_INTERNAL_BASE_URL.rstrip('/')}"
        f"/internal/mcp/grants/{grant_id}"
    )
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.delete(url, headers=headers)
    except httpx.HTTPError as exc:
        logger.warning("Grant folder delete failed: %s", exc)
        return False
    return response.status_code in (200, 204)
