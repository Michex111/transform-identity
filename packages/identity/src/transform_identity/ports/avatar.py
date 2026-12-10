"""Avatar-processing port.

Validation (size, extension, magic bytes) is application policy; decoding and
re-encoding an image is infrastructure. Keeping the transcoder behind a port
means the service can be exercised with a fake and a different image library can
be adopted without touching the endpoint or the use case.
"""

from __future__ import annotations

from typing import Protocol


class ImageTranscodingError(Exception):
    """The supplied bytes could not be decoded as an image."""


class ImageTooComplexError(ImageTranscodingError):
    """The image is too large to decode safely (a decompression bomb)."""


class ImageTranscoderPort(Protocol):
    async def to_webp(self, data: bytes) -> bytes: ...
