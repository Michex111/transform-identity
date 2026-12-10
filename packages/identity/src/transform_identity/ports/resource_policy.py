"""Port for resource-level policy owned by transform-api.

Identity owns the generic OAuth grant (user, client, scopes); transform owns the
folder tree, history scope and account-owned resources. The application services
talk to this port so the HTTP transport, URL layout and failure handling stay in
an adapter.
"""

from __future__ import annotations

from typing import Any, Protocol


class ResourcePolicyError(RuntimeError):
    """The resource service is unreachable or rejected a mandatory write."""


class ResourcePolicyPort(Protocol):
    async def list_folders(self, user_id: int) -> list[dict[str, Any]]: ...

    async def get_grant_folder_scope(self, grant_id: str) -> dict[str, Any] | None: ...

    async def set_grant_folder_scope(
        self,
        *,
        grant_id: str,
        user_id: int,
        folder_access: str,
        folder_id: str | None,
        history_scope: str,
    ) -> bool: ...

    async def delete_grant_folder_scope(self, grant_id: str) -> bool: ...

    async def purge_account(self, user_id: int) -> None: ...
