"""Pillow-backed avatar transcoder."""

from __future__ import annotations

import asyncio
import io

from PIL import Image, ImageOps, UnidentifiedImageError

from transform_identity.ports.avatar import ImageTooComplexError, ImageTranscodingError

AVATAR_SIZE_PX = 256
AVATAR_WEBP_QUALITY = 82
AVATAR_WEBP_METHOD = 4


class PillowImageTranscoder:
    """Downscales an uploaded image into a square WebP off the event loop."""

    async def to_webp(self, data: bytes) -> bytes:
        try:
            return await asyncio.to_thread(self._render, data)
        except Image.DecompressionBombError as exc:
            raise ImageTooComplexError("image is too large to process") from exc
        except (UnidentifiedImageError, OSError, ValueError) as exc:
            raise ImageTranscodingError("image could not be decoded") from exc

    @staticmethod
    def _render(data: bytes) -> bytes:
        with Image.open(io.BytesIO(data)) as opened:
            image = ImageOps.exif_transpose(opened)
            image = image.convert("RGB")

            width, height = image.size
            side = min(width, height)
            left = (width - side) // 2
            top = (height - side) // 2
            image = image.crop((left, top, left + side, top + side))
            image = image.resize((AVATAR_SIZE_PX, AVATAR_SIZE_PX), Image.Resampling.LANCZOS)

            buffer = io.BytesIO()
            image.save(
                buffer,
                format="WEBP",
                quality=AVATAR_WEBP_QUALITY,
                method=AVATAR_WEBP_METHOD,
            )
            return buffer.getvalue()
