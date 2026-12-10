"""
Security utilities: password hashing and API key generation.

Rules:
- Passwords and API keys are ALWAYS hashed before storage
- Raw values are NEVER logged
- argon2id is used (OWASP recommended, memory-hard)
- API keys have a recognisable prefix ("ask_") for auditability
"""

from __future__ import annotations

import base64
import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# ---------------------------------------------------------------
# Argon2id configuration (OWASP recommended minimums 2024)
# ---------------------------------------------------------------
_hasher = PasswordHasher(
    time_cost=3,  # iterations
    memory_cost=65536,  # 64 MiB
    parallelism=1,
    hash_len=32,
    salt_len=16,
)

API_KEY_PREFIX = "ask_"


# ---------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------
def hash_password(plain_password: str) -> str:
    """Hash a plain-text password with argon2id. Returns the encoded hash."""
    return _hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plain-text password against a stored argon2id hash.
    Returns False (never raises) on mismatch — consistent-time comparison.
    """
    try:
        return _hasher.verify(hashed_password, plain_password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def needs_rehash(hashed_password: str) -> bool:
    """
    Return True if the hash was created with outdated parameters
    and should be re-hashed on next successful login.
    """
    return _hasher.check_needs_rehash(hashed_password)


_dummy_password_hash: str | None = None


def dummy_password_hash() -> str:
    """Return a valid Argon2 hash for constant-work failed logins.

    Used when an account does not exist (or is locked) so those requests still
    perform one password verification and take comparable time to a wrong
    password on a real account, preventing user enumeration via timing.
    """
    global _dummy_password_hash
    if _dummy_password_hash is None:
        _dummy_password_hash = _hasher.hash("dummy_password_that_is_never_valid")
    return _dummy_password_hash


# ---------------------------------------------------------------
# API Key generation and hashing
# ---------------------------------------------------------------
def generate_api_key() -> tuple[str, str]:
    """
    Generate a new agent API key.

    Returns:
        (raw_key, hashed_key)

    The raw_key is returned ONCE to the caller and must NEVER be stored.
    Only hashed_key is stored in the database.

    Format: ask_{url-safe-base64(32 random bytes)}
    """
    raw_bytes = secrets.token_bytes(32)
    raw_key = API_KEY_PREFIX + base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode()
    hashed_key = _hasher.hash(raw_key)
    return raw_key, hashed_key


def hash_api_key(raw_key: str) -> str:
    """Hash a raw API key for storage or lookup."""
    return _hasher.hash(raw_key)


def fingerprint_api_key(raw_key: str) -> str:
    """Create a deterministic SHA-256 fingerprint for API-key lookup."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_key(raw_key: str, hashed_key: str) -> bool:
    """
    Verify a raw API key against its stored hash.
    Returns False on mismatch — never raises.
    """
    try:
        return _hasher.verify(hashed_key, raw_key)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


_dummy_api_key_hash: str | None = None


def dummy_api_key_hash() -> str:
    """Return a valid Argon2 hash for constant-work failed lookups.

    Used when an agent identifier does not exist so unknown-agent requests
    take comparable time to wrong-key requests.
    """
    global _dummy_api_key_hash
    if _dummy_api_key_hash is None:
        _dummy_api_key_hash = _hasher.hash("ask_dummy_key_that_is_never_valid")
    return _dummy_api_key_hash


# ---------------------------------------------------------------
# Session token generation
# ---------------------------------------------------------------
def generate_session_token() -> str:
    """
    Generate a cryptographically secure session token (64 hex chars = 256 bits).
    Stored in Redis after being hashed; sent to client as-is via HttpOnly cookie.
    """
    return secrets.token_hex(32)


def hash_session_token(token: str) -> str:
    """
    Deterministic hash of a session token for Redis key lookup.
    Uses SHA-256 (not argon2) because lookup must be fast.
    """
    import hashlib

    return hashlib.sha256(token.encode()).hexdigest()
