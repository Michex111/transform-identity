"""Port definitions (the driving side of the hexagonal boundary).

Application services depend only on these protocols. Concrete transports and
data stores are supplied by ``transform_identity.adapters`` and wired in
``transform_identity.bootstrap``.
"""

from transform_identity.ports.avatar import (
    ImageTooComplexError,
    ImageTranscoderPort,
    ImageTranscodingError,
)
from transform_identity.ports.messaging import (
    EmailMessage,
    EmailPort,
    SmsMessage,
    SmsPort,
)
from transform_identity.ports.rate_limit import RateLimiterPort
from transform_identity.ports.resource_policy import (
    ResourcePolicyError,
    ResourcePolicyPort,
)

__all__ = [
    "EmailMessage",
    "EmailPort",
    "ImageTooComplexError",
    "ImageTranscoderPort",
    "ImageTranscodingError",
    "RateLimiterPort",
    "ResourcePolicyError",
    "ResourcePolicyPort",
    "SmsMessage",
    "SmsPort",
]
