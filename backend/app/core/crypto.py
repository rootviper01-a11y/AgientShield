"""Symmetric encryption-at-rest for integration credentials.

The project already hashes passwords and API keys with argon2id, but hashing is
one-way: a GitHub installation token must be *recoverable* to call the GitHub
API, so it is encrypted instead. Fernet (AES-128-CBC + HMAC-SHA256, authenticated)
is used so a tampered ciphertext fails closed rather than decrypting to garbage.

Key management is compatible with the existing secret model: a dedicated
Fernet key may be supplied, otherwise one is derived from ``SECRET_KEY`` with
HKDF-SHA256 and a domain-separation label, so the credential key is never the
raw application secret and never reused for another purpose.

Plaintext and key material are never logged. Decryption errors raise a generic
exception that carries no ciphertext or key detail.
"""

from __future__ import annotations

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = [
    "CredentialCipher",
    "CredentialDecryptionError",
    "derive_fernet_key",
    "generate_fernet_key",
]


class CredentialDecryptionError(Exception):
    """Raised when a credential ciphertext is invalid, tampered, or undecryptable.

    Deliberately carries no detail: the ciphertext, key, and plaintext are all
    sensitive and must never reach a log line or an API response.
    """


def generate_fernet_key() -> str:
    """Return a new url-safe base64 Fernet key for operator configuration."""
    return Fernet.generate_key().decode("ascii")


def derive_fernet_key(secret: str, *, info: bytes) -> bytes:
    """Derive a 32-byte Fernet key from an application secret via HKDF-SHA256.

    ``info`` domain-separates the derivation so the same secret yields distinct
    keys for distinct purposes. The output is url-safe base64, as Fernet requires.
    """
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info)
    raw = hkdf.derive(secret.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)


class CredentialCipher:
    """Authenticated symmetric encryption for short credential strings."""

    __slots__ = ("_fernet",)

    def __init__(self, key: bytes) -> None:
        # Fernet validates the key shape (32 url-safe base64 bytes) and raises
        # ValueError on a malformed key, so an invalid configuration fails closed.
        self._fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        """Encrypt a credential string into an opaque, authenticated token."""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> str:
        """Decrypt a credential token; fail closed on any invalid ciphertext."""
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError, UnicodeDecodeError) as exc:
            raise CredentialDecryptionError() from exc
