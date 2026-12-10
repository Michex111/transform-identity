"""HTTP adapter for the resource-policy port (transform-api internal API).

Identity owns the generic grant; transform owns the folder tree and history
scope. These calls are best-effort for rendering the consent screen, but the
*write* is mandatory for a folder-scoped grant: the hosted consent flow only
offers folder confinement when transform is reachable, and a failed write leaves
the grant fail-closed (``FOLDER`` with no folder denies).

``purge_account`` is the exception: it is part of account deletion, so a
failure is raised instead of being logged and ignored.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from transform_identity.config import Settings, get_settings
from transform_identity.ports.resource_policy import ResourcePolicyError

logger = logging.getLogger(__name__)


class TransformResourcePolicy:
    """Adapter implementing ``ResourcePolicyPort`` over transform's internal API."""

    def __init__(
        self,
        *,
        base_url: str,
        internal_token: str | None,
        is_production: bool,
        timeout_seconds: float = 5.0,
        purge_timeout_seconds: float = 15.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._internal_token = internal_token
        self._is_production = is_production
        self._timeout = timeout_seconds
        self._purge_timeout = purge_timeout_seconds

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> TransformResourcePolicy:
        settings = settings or get_settings()
        token = settings.INTERNAL_TOKEN
        return cls(
            base_url=settings.TRANSFORM_INTERNAL_BASE_URL,
            internal_token=token.get_secret_value() if token is not None else None,
            is_production=settings.is_production,
        )

    @property
    def _headers(self) -> dict[str, str] | None:
        if self._internal_token is None:
            return None
        return {"X-Internal-Token": self._internal_token}

    def _url(self, path: str) -> str:
        return f"{self._base_url}{path}"

    async def list_folders(self, user_id: int) -> list[dict[str, Any]]:
        headers = self._headers
        if headers is None:
            return []
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.get(
                    self._url("/internal/mcp/folders"),
                    params={"user_id": user_id},
                    headers=headers,
                )
            if response.status_code != 200:
                logger.warning("Folder list failed: status=%s", response.status_code)
                return []
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("Folder list unavailable: %s", exc)
            return []
        folders = payload.get("folders", []) if isinstance(payload, dict) else []
        return [folder for folder in folders if isinstance(folder, dict)]

    async def get_grant_folder_scope(self, grant_id: str) -> dict[str, Any] | None:
        """The folder/history binding transform stores for ``grant_id``.

        ``None`` covers both "not bound" (404) and "transform is unavailable";
        the caller renders the conservative default, since an unbound grant
        denies Drive access anyway.
        """
        headers = self._headers
        if headers is None:
            return None
        url = self._url(f"/internal/mcp/grants/{grant_id}/folder-scope")
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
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
        self,
        *,
        grant_id: str,
        user_id: int,
        folder_access: str,
        folder_id: str | None,
        history_scope: str,
    ) -> bool:
        headers = self._headers
        if headers is None:
            return False
        url = self._url(f"/internal/mcp/grants/{grant_id}/folder-scope")
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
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

    async def delete_grant_folder_scope(self, grant_id: str) -> bool:
        headers = self._headers
        if headers is None:
            return False
        url = self._url(f"/internal/mcp/grants/{grant_id}")
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.delete(url, headers=headers)
        except httpx.HTTPError as exc:
            logger.warning("Grant folder delete failed: %s", exc)
            return False
        return response.status_code in (200, 204)

    async def purge_account(self, user_id: int) -> None:
        """Ask the resource service to idempotently purge transform-owned rows.

        A missing ``INTERNAL_TOKEN`` is tolerated in development (the call is
        skipped with a warning) but is a hard failure in production. The token
        is never logged.
        """
        headers = self._headers
        if headers is None:
            if self._is_production:
                raise ResourcePolicyError("INTERNAL_TOKEN is not configured")
            logger.warning(
                "INTERNAL_TOKEN unset; skipping transform account purge for user %s", user_id
            )
            return

        url = self._url(f"/internal/accounts/{user_id}/purge")
        try:
            async with httpx.AsyncClient(timeout=self._purge_timeout) as client:
                response = await client.post(url, headers=headers)
        except httpx.HTTPError as exc:
            raise ResourcePolicyError("account purge request failed") from exc

        if response.status_code >= 400:
            raise ResourcePolicyError(
                f"account purge returned HTTP {response.status_code}"
            )
