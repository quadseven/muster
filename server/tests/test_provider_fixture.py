"""Tests for the session-scoped RSA key shared across provider fixtures."""
from __future__ import annotations

import asyncio

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.conftest import ADMIN_SUBJECT, FakeProvider

_SEEN_PROVIDERS: list[FakeProvider] = []


def test_provider_uses_3072_bit_session_key(
    provider: FakeProvider,
    provider_rsa_key: rsa.RSAPrivateKey,
) -> None:
    assert provider.key is provider_rsa_key
    assert provider.key.key_size == 3072


@pytest.mark.parametrize(
    ("mutated_kid", "mutated_subject"),
    [
        ("rotated-key-a", "s-0002-first"),
        ("rotated-key-b", "s-0003-second"),
    ],
)
def test_provider_shares_key_without_leaking_state(
    provider: FakeProvider,
    provider_rsa_key: rsa.RSAPrivateKey,
    mutated_kid: str,
    mutated_subject: str,
) -> None:
    assert provider.key is provider_rsa_key
    assert provider.kid == "key-1"
    assert provider.subject == ADMIN_SUBJECT
    assert all(previous is not provider for previous in _SEEN_PROVIDERS)
    _SEEN_PROVIDERS.append(provider)
    provider.kid = mutated_kid
    provider.subject = mutated_subject


def test_provider_signs_and_verifies_real_tokens(provider: FakeProvider) -> None:
    sign_in = provider.sign_in()
    started = sign_in.start()
    code, state = provider.redeem(started.url)
    admin, _ = asyncio.run(sign_in.finish(code, state, started.flow))
    assert admin.subject == ADMIN_SUBJECT


def test_direct_fake_provider_generates_independent_3072_bit_key(
    provider_rsa_key: rsa.RSAPrivateKey,
) -> None:
    standalone = FakeProvider()
    assert standalone.key.key_size == 3072
    assert standalone.key is not provider_rsa_key
    assert (
        standalone.key.public_key().public_numbers()
        != provider_rsa_key.public_key().public_numbers()
    )
