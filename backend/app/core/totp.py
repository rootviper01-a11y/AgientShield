"""RFC 6238 TOTP using only the standard library.

SHA-1 / 6 digits / 30-second step is the profile every authenticator app
supports. Secrets are 160-bit random values, base32-encoded for provisioning.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6
TOTP_ISSUER = "AgentShield"


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode_secret(secret: str) -> bytes:
    padded = secret + "=" * (-len(secret) % 8)
    return base64.b32decode(padded.upper())


def totp_at(secret: str, timestamp: int, *, step: int = TOTP_STEP_SECONDS) -> str:
    counter = timestamp // step
    # HMAC-SHA1 is the RFC 6238 default and is not affected by SHA-1 collisions.
    digest = hmac.new(  # noqa: S324
        _decode_secret(secret), struct.pack(">Q", counter), hashlib.sha1
    ).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**TOTP_DIGITS)).zfill(TOTP_DIGITS)


def verify_totp(
    secret: str, code: str, *, at_time: int | None = None, window: int = 1
) -> int | None:
    """Return the matched timestep, or None.

    The timestep (not a boolean) lets callers enforce one-time use: a code is
    only accepted when its timestep is newer than the last accepted one.
    ``window`` tolerates one step of clock drift in either direction.
    """
    if len(code) != TOTP_DIGITS or not code.isdigit():
        return None
    now = int(time.time()) if at_time is None else at_time
    current = now // TOTP_STEP_SECONDS
    for timestep in range(current - window, current + window + 1):
        candidate = totp_at(secret, timestep * TOTP_STEP_SECONDS)
        if hmac.compare_digest(candidate, code):
            return timestep
    return None


def provisioning_uri(secret: str, account_email: str) -> str:
    label = quote(f"{TOTP_ISSUER}:{account_email}", safe="")
    params = (
        f"secret={secret}&issuer={quote(TOTP_ISSUER)}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}"
    )
    return f"otpauth://totp/{label}?{params}"
