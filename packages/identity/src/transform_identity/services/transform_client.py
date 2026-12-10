"""Backward-compatible facade over the resource-policy adapter.

The HTTP transport used to live here. It now implements
:class:`transform_identity.ports.ResourcePolicyPort` in
:mod:`transform_identity.adapters.transform_http` and is injected into the
application services. These module-level functions remain for callers that
still import them directly and always use the default adapter.
"""

from __future__ import annotations

from typing import Any

from transform_identity.ports import ResourcePolicyPort
from transform_identity.ports.resource_policy import ResourcePolicyError


def get_resource_policy() -> ResourcePolicyPort:
    from transform_identity.bootstrap import get_resource_policy as build_policy

    return build_policy()


async def list_folders(user_id: int) -> list[dict[str, Any]]:
    return await get_resource_policy().list_folders(user_id)


async def get_grant_folder_scope(grant_id: str) -> dict[str, Any] | None:
    return await get_resource_policy().get_grant_folder_scope(grant_id)


async def set_grant_folder_scope(
    *,
    grant_id: str,
    user_id: int,
    folder_access: str,
    folder_id: str | None,
    history_scope: str,
) -> bool:
    return await get_resource_policy().set_grant_folder_scope(
        grant_id=grant_id,
        user_id=user_id,
        folder_access=folder_access,
        folder_id=folder_id,
        history_scope=history_scope,
    )


async def delete_grant_folder_scope(grant_id: str) -> bool:
    return await get_resource_policy().delete_grant_folder_scope(grant_id)


async def purge_account(user_id: int) -> None:
    await get_resource_policy().purge_account(user_id)


__all__ = [
    "ResourcePolicyError",
    "delete_grant_folder_scope",
    "get_grant_folder_scope",
    "list_folders",
    "purge_account",
    "set_grant_folder_scope",
]
