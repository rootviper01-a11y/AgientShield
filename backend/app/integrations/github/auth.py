"""GitHub App authentication: RS256 JWT minting.

GitHub App installation tokens are obtained by signing a short-lived JWT with the
App's RSA private key (RS256) and exchanging it at
``POST /app/installations/{id}/access_tokens``. The JWT is assembled manually with
``cryptography`` so no separate JWT dependency is required.

The private key and the signed JWT are secrets: neither is logged, persisted, or
returned to a caller. Only the resulting short-lived installation token is used,
and it is cached encrypted (see ``credentials.py``).
"""

from __future__ import annotations

import base64
import json
import time

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.integrations.github.errors import GithubCredentialError

__all__ = ["create_app_jwt"]

# GitHub permits a maximum JWT lifetime of 10 minutes. Backdate iat for clock
# drift and keep exp within the window.
_JWT_LIFETIME_SECONDS = 540
_JWT_BACKDATE_SECONDS = 60


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def create_app_jwt(
    app_id: str,
    private_key_pem: str,
    *,
    issued_at: int | None = None,
) -> str:
    """Return a signed RS256 App JWT. Raises GithubCredentialError on a bad key."""
    now = issued_at if issued_at is not None else int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {
        "iat": now - _JWT_BACKDATE_SECONDS,
        "exp": now + _JWT_LIFETIME_SECONDS,
        "iss": app_id,
    }
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}"
        f".{_b64url(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    try:
        key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise GithubCredentialError() from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise GithubCredentialError()
    signature = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{_b64url(signature)}"
