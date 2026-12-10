"""Avatar upload and removal use cases.

Size/extension/magic-byte checks are application policy; decoding is delegated
to :class:`ImageTranscoderPort`. The endpoint therefore only reads the upload
and maps the typed error.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.models.user import UserModel
from transform_identity.ports import (
    ImageTooComplexError,
    ImageTranscoderPort,
    ImageTranscodingError,
)
from transform_identity.services.errors import AvatarInvalidError, AvatarTooLargeError

logger = logging.getLogger("transform_identity.avatars")

#: Hard cap on an avatar upload, enforced before decoding.
MAX_AVATAR_UPLOAD_BYTES = 2 * 1024 * 1024

_AVATAR_EXTENSIONS = frozenset({"png", "jpg", "jpeg", "webp"})

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_JPEG_SIGNATURE = b"\xff\xd8\xff"


def _extension_of(filename: str) -> str:
    return Path(filename).suffix.lower().lstrip(".")


def _signature_matches(data: bytes, extension: str) -> bool:
    if extension == "png":
        return data.startswith(_PNG_SIGNATURE)
    if extension in {"jpg", "jpeg"}:
        return data.startswith(_JPEG_SIGNATURE)
    if extension == "webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


class AvatarService:
    def __init__(self, transcoder: ImageTranscoderPort) -> None:
        self._transcoder = transcoder

    async def upload(
        self,
        db: AsyncSession,
        user: UserModel,
        *,
        filename: str,
        data: bytes,
    ) -> None:
        if not filename:
            raise AvatarInvalidError("Attach an image file.")
        if len(data) > MAX_AVATAR_UPLOAD_BYTES:
            raise AvatarTooLargeError(
                "That image is larger than 2 MB. Choose a smaller file."
            )
        if not data:
            raise AvatarInvalidError("The uploaded file is empty.")

        extension = _extension_of(filename)
        if extension not in _AVATAR_EXTENSIONS:
            raise AvatarInvalidError("Avatars must be a PNG, JPEG or WebP image.")
        if not _signature_matches(data, extension):
            raise AvatarInvalidError(
                "That file's contents do not match its extension. Upload a real image."
            )

        try:
            rendered = await self._transcoder.to_webp(data)
        except ImageTooComplexError:
            logger.warning("Rejected a decompression-bomb avatar for user %s", user.id)
            raise AvatarInvalidError("That image is too large to process.") from None
        except ImageTranscodingError as exc:
            logger.warning("Rejected an undecodable avatar for user %s: %s", user.id, exc)
            raise AvatarInvalidError("That file could not be read as an image.") from None

        user.avatar_data = rendered
        user.avatar_content_type = "image/webp"
        user.avatar_updated_at = datetime.now(UTC)
        await db.commit()

    async def remove(self, db: AsyncSession, user: UserModel) -> None:
        user.avatar_data = None
        user.avatar_content_type = None
        user.avatar_updated_at = None
        await db.commit()
