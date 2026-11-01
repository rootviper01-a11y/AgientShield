"""
Unit tests for core security utilities.

These tests run without a database or network — pure function tests.
Every code path in app/core/security.py must be covered here.
"""

from __future__ import annotations

from app.core.security import (
    API_KEY_PREFIX,
    generate_api_key,
    generate_session_token,
    hash_password,
    hash_session_token,
    needs_rehash,
    verify_api_key,
    verify_password,
)


class TestPasswordHashing:
    def test_hash_is_not_plaintext(self) -> None:
        plain = "SuperSecretPassword123!"
        hashed = hash_password(plain)
        assert plain not in hashed
        assert len(hashed) > 50  # argon2id output is long

    def test_verify_correct_password_returns_true(self) -> None:
        plain = "correct-horse-battery-staple"
        hashed = hash_password(plain)
        assert verify_password(plain, hashed) is True

    def test_verify_wrong_password_returns_false(self) -> None:
        hashed = hash_password("correct")
        assert verify_password("wrong", hashed) is False

    def test_verify_never_raises_on_garbage_input(self) -> None:
        # Should return False, not raise
        assert verify_password("any", "not-a-valid-hash") is False

    def test_two_hashes_of_same_password_are_different(self) -> None:
        """argon2id uses a random salt — identical inputs produce different hashes."""
        plain = "same-password"
        h1 = hash_password(plain)
        h2 = hash_password(plain)
        assert h1 != h2

    def test_needs_rehash_returns_bool(self) -> None:
        hashed = hash_password("test")
        result = needs_rehash(hashed)
        assert isinstance(result, bool)


class TestAPIKeyGeneration:
    def test_raw_key_has_correct_prefix(self) -> None:
        raw_key, _ = generate_api_key()
        assert raw_key.startswith(API_KEY_PREFIX)

    def test_raw_key_is_sufficiently_long(self) -> None:
        raw_key, _ = generate_api_key()
        # prefix (4) + base64(32 bytes) ≈ 47 chars minimum
        assert len(raw_key) >= 40

    def test_hashed_key_differs_from_raw(self) -> None:
        raw_key, hashed_key = generate_api_key()
        assert raw_key != hashed_key

    def test_verify_correct_key_returns_true(self) -> None:
        raw_key, hashed_key = generate_api_key()
        assert verify_api_key(raw_key, hashed_key) is True

    def test_verify_wrong_key_returns_false(self) -> None:
        _, hashed_key = generate_api_key()
        assert verify_api_key("ask_wrongkey", hashed_key) is False

    def test_verify_never_raises_on_invalid_hash(self) -> None:
        assert verify_api_key("ask_any", "invalid-hash") is False

    def test_two_generated_keys_are_unique(self) -> None:
        k1, _ = generate_api_key()
        k2, _ = generate_api_key()
        assert k1 != k2


class TestSessionToken:
    def test_token_is_64_hex_chars(self) -> None:
        token = generate_session_token()
        assert len(token) == 64
        assert all(c in "0123456789abcdef" for c in token)

    def test_tokens_are_unique(self) -> None:
        tokens = {generate_session_token() for _ in range(100)}
        assert len(tokens) == 100  # No collisions in 100 samples

    def test_hash_is_deterministic(self) -> None:
        token = generate_session_token()
        h1 = hash_session_token(token)
        h2 = hash_session_token(token)
        assert h1 == h2

    def test_hash_differs_from_token(self) -> None:
        token = generate_session_token()
        hashed = hash_session_token(token)
        assert token != hashed

    def test_different_tokens_produce_different_hashes(self) -> None:
        t1 = generate_session_token()
        t2 = generate_session_token()
        assert hash_session_token(t1) != hash_session_token(t2)
