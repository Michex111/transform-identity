"""Configuration resolution, including first-deploy issuer discovery."""

from __future__ import annotations

import pytest
from transform_identity.config import Settings


def test_issuer_comes_from_render_external_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """Render injects the final hostname; a first deploy cannot know it upfront.

    Without this, ``iss`` would have to be guessed before the service exists, and
    a guess that differs from the real hostname makes every issued token
    unverifiable by every consumer.
    """
    monkeypatch.delenv("IDENTITY_ISSUER", raising=False)
    monkeypatch.setenv("RENDER_EXTERNAL_URL", "https://transform-identity.onrender.com/")
    assert Settings().IDENTITY_ISSUER == "https://transform-identity.onrender.com"


def test_explicit_issuer_wins_over_render(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RENDER_EXTERNAL_URL", "https://transform-identity.onrender.com")
    monkeypatch.setenv("IDENTITY_ISSUER", "https://identity.example.com")
    assert Settings().IDENTITY_ISSUER == "https://identity.example.com"


def test_issuer_falls_back_to_the_development_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("IDENTITY_ISSUER", raising=False)
    monkeypatch.delenv("RENDER_EXTERNAL_URL", raising=False)
    assert Settings().IDENTITY_ISSUER == "http://localhost:8100"
