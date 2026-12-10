"""Password hashing and verification (Argon2id)."""

from __future__ import annotations

import asyncio

from pwdlib import PasswordHash

_password_hash = PasswordHash.recommended()

#: A valid Argon2 hash for a throwaway password. Login still runs one verification when the
#: identifier resolves to no account, so a miss costs the same as a hit (no user enumeration by
#: timing).
DUMMY_PASSWORD_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$2SAM5hX5kD0fhZyVF+L3/Q"
    "$+x3jU3P9gEMIZVEGPutfCS3UmAEaZg31jFuFCwYvGgs"
)

#: Account password policy. Shared by registration, change-password and reset schemas.
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


def hash_password(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return _password_hash.verify(plain_password, hashed_password)


async def hash_password_async(password: str) -> str:
    return await asyncio.to_thread(hash_password, password)


async def verify_password_async(plain_password: str, hashed_password: str) -> bool:
    return await asyncio.to_thread(verify_password, plain_password, hashed_password)


async def burn_password_check(password: str) -> None:
    """Run a verification against the dummy hash to equalise timing."""
    await asyncio.to_thread(verify_password, password, DUMMY_PASSWORD_HASH)
