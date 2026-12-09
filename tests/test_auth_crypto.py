from __future__ import annotations

from argon2 import PasswordHasher

from shared.auth_crypto import (
    hash_device_token,
    mint_device_secrets,
    token_shape_ok,
    verify_device_token,
)


def _fast_hasher() -> PasswordHasher:
    # Test-only weaker parameters; production uses shared.constants defaults.
    return PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


def test_mint_produces_expected_shapes() -> None:
    secrets = mint_device_secrets()
    assert len(secrets.device_id) == 32
    int(secrets.device_id, 16)
    assert token_shape_ok(secrets.device_id, secrets.device_token)


def test_hash_and_verify_roundtrip() -> None:
    hasher = _fast_hasher()
    secrets = mint_device_secrets()
    token_hash = hash_device_token(secrets.device_token, hasher=hasher)
    assert secrets.device_token not in token_hash
    assert token_hash.startswith("$argon2id$")
    assert verify_device_token(token_hash, secrets.device_token, hasher=hasher)
    assert not verify_device_token(token_hash, secrets.device_token + "x", hasher=hasher)


def test_verify_rejects_garbage_hash() -> None:
    assert not verify_device_token("not-a-hash", mint_device_secrets().device_token)


def test_token_shape_rejects_short_token() -> None:
    assert not token_shape_ok("a" * 32, "short")


def test_no_plaintext_store_helpers_exposed() -> None:
    import shared.auth_crypto as mod

    banned = {
        "store_token",
        "save_token",
        "write_plaintext_token",
        "persist_token",
    }
    assert banned.isdisjoint(set(dir(mod)))
