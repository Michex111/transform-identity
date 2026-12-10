"""Derived user-profile presentation values.

``display_name``, ``initials`` and ``avatar_url`` are computed projections of
``first_name``/``last_name`` and of the avatar bytes, not stored columns. They
cannot be produced by ``UserResponse.model_validate`` (three fields are required
but have no ORM counterpart), so every call site builds the model explicitly via
:func:`to_user_response`. Everything here is pure and works on any object with
the same attributes, so it is testable without a database.
"""

from __future__ import annotations

import logging
from base64 import b64encode
from typing import TYPE_CHECKING

from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.schemas.auth import UserResponse
from transform_identity.security.passwords import hash_password_async, verify_password_async
from transform_identity.services.errors import InvalidPasswordError

if TYPE_CHECKING:  # pragma: no cover - typing only
    from transform_identity.models.user import UserModel

logger = logging.getLogger("transform_identity.users")


def _clean_name(value: str | None) -> str | None:
    """``value`` trimmed, or ``None`` when absent or only whitespace."""
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    return trimmed or None


def display_name_for(user: UserModel) -> str:
    """The name to print beside the avatar (never empty)."""
    parts = [
        part
        for part in (_clean_name(user.first_name), _clean_name(user.last_name))
        if part is not None
    ]
    if parts:
        return " ".join(parts)
    return _clean_name(user.username) or "Account"


def initials_for(user: UserModel) -> str:
    """The monogram shown when there is no picture (never empty)."""
    first = _clean_name(user.first_name)
    last = _clean_name(user.last_name)
    from_names = (first[:1] if first else "") + (last[:1] if last else "")
    if from_names:
        return from_names.upper()

    username = _clean_name(user.username)
    if username:
        return username[:2].upper()
    return "?"


def avatar_data_url_for(user: UserModel) -> str | None:
    """The avatar as an inline ``data:`` URL, or ``None`` when unset."""
    data = getattr(user, "avatar_data", None)
    if not data:
        return None
    content_type = getattr(user, "avatar_content_type", None) or "image/webp"
    return f"data:{content_type};base64,{b64encode(data).decode('ascii')}"


def to_user_response(user: UserModel) -> UserResponse:
    """Build the API representation of ``user`` explicitly.

    Explicit rather than ``model_validate`` so the computed fields are supplied
    and an added ``UserResponse`` field fails loudly here rather than silently
    serialising as absent.
    """
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        is_active=user.is_active,
        created_at=user.created_at,
        email_verified=user.email_verified,
        first_name=user.first_name,
        last_name=user.last_name,
        display_name=display_name_for(user),
        initials=initials_for(user),
        avatar_url=avatar_data_url_for(user),
        phone_number=user.phone_number,
        phone_verified=user.phone_verified,
        default_save_folder_id=user.default_save_folder_id,
    )


async def update_user_profile(
    db: AsyncSession, user: UserModel, updates: dict[str, object]
) -> UserResponse:
    """Apply a partial profile update and return the computed representation."""
    changed: list[str] = []

    for field in ("first_name", "last_name"):
        if field in updates:
            value = updates[field]
            trimmed = value.strip() if isinstance(value, str) else None
            setattr(user, field, trimmed or None)
            changed.append(field)

    if "default_save_folder_id" in updates:
        # The folder table is transform-owned and identity cannot resolve it
        # here; the value is stored as submitted (nullable, blank -> root).
        folder = updates["default_save_folder_id"]
        trimmed_folder = folder.strip() if isinstance(folder, str) else None
        user.default_save_folder_id = trimmed_folder or None
        changed.append("default_save_folder_id")

    if changed:
        await db.commit()
        logger.info(
            "profile_updated",
            extra={
                "user_id": user.id,
                "action": "update",
                "resource": "user_profile",
                "fields": ",".join(changed),
            },
        )
    return to_user_response(user)


async def change_user_password(
    db: AsyncSession,
    user: UserModel,
    *,
    current_password: str,
    new_password: str,
) -> None:
    if not await verify_password_async(current_password, user.hashed_password):
        raise InvalidPasswordError("Current password is incorrect.")
    user.hashed_password = await hash_password_async(new_password)
    await db.commit()
