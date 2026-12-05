"""Credential encryption-at-rest and GitHub App RS256 JWT minting (PART B/F).

These are pure unit tests: no database, no network, no real credentials. They
prove that installation tokens are recoverable only with the right key, that
tampering fails closed, that key derivation is domain-separated, and that the App
JWT is a valid short-lived RS256 token whose signature verifies.
"""

from __future__ import annotations

import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.core.crypto import (
    CredentialCipher,
    CredentialDecryptionError,
    derive_fernet_key,
    generate_fernet_key,
)
from app.integrations.github.auth import create_app_jwt
from app.integrations.github.errors import GithubCredentialError

_INFO = b"agentshield.github.credential.v1"


def _rsa_pem() -> tuple[str, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return pem, key


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def test_fernet_round_trip_recovers_plaintext() -> None:
    cipher = CredentialCipher(generate_fernet_key().encode("ascii"))
    token = "ghs_secret_installation_token"
    encrypted = cipher.encrypt(token)
    assert encrypted != token
    assert token not in encrypted
    assert cipher.decrypt(encrypted) == token


def test_fernet_tampered_ciphertext_fails_closed() -> None:
    cipher = CredentialCipher(generate_fernet_key().encode("ascii"))
    encrypted = cipher.encrypt("ghs_token")
    tampered = encrypted[:-4] + ("AAAA" if encrypted[-4:] != "AAAA" else "BBBB")
    with pytest.raises(CredentialDecryptionError):
        cipher.decrypt(tampered)


def test_fernet_wrong_key_fails_closed() -> None:
    plaintext = "ghs_token"
    encrypted = CredentialCipher(generate_fernet_key().encode("ascii")).encrypt(plaintext)
    other = CredentialCipher(generate_fernet_key().encode("ascii"))
    with pytest.raises(CredentialDecryptionError):
        other.decrypt(encrypted)


def test_fernet_garbage_ciphertext_fails_closed() -> None:
    cipher = CredentialCipher(generate_fernet_key().encode("ascii"))
    with pytest.raises(CredentialDecryptionError):
        cipher.decrypt("not-a-valid-fernet-token")


def test_invalid_key_shape_is_rejected() -> None:
    with pytest.raises(ValueError):
        CredentialCipher(b"too-short")


def test_derived_key_is_deterministic_and_domain_separated() -> None:
    secret = "test-secret-key-that-is-long-enough-for-validation"
    first = derive_fernet_key(secret, info=_INFO)
    again = derive_fernet_key(secret, info=_INFO)
    other = derive_fernet_key(secret, info=b"agentshield.other.purpose.v1")
    assert first == again
    assert first != other
    # A derived key must be usable by Fernet (32 url-safe base64 bytes).
    assert CredentialCipher(first).decrypt(CredentialCipher(first).encrypt("x")) == "x"


def test_generate_fernet_key_is_usable() -> None:
    key = generate_fernet_key()
    cipher = CredentialCipher(key.encode("ascii"))
    assert cipher.decrypt(cipher.encrypt("value")) == "value"


def test_app_jwt_is_valid_rs256_and_verifies() -> None:
    pem, key = _rsa_pem()
    now = int(time.time())
    jwt = create_app_jwt("123456", pem, issued_at=now)
    header_b64, payload_b64, signature_b64 = jwt.split(".")
    header = json.loads(_b64url_decode(header_b64))
    payload = json.loads(_b64url_decode(payload_b64))
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert payload["iss"] == "123456"
    assert payload["iat"] == now - 60
    assert payload["exp"] == now + 540
    assert payload["exp"] - payload["iat"] <= 600  # GitHub max JWT lifetime

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    key.public_key().verify(
        _b64url_decode(signature_b64), signing_input, padding.PKCS1v15(), hashes.SHA256()
    )


def test_app_jwt_rejects_malformed_private_key() -> None:
    with pytest.raises(GithubCredentialError):
        create_app_jwt(
            "123456", "-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----"
        )


def test_app_jwt_rejects_non_rsa_key() -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    ec_key = ec.generate_private_key(ec.SECP256R1())
    pem = ec_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    with pytest.raises(GithubCredentialError):
        create_app_jwt("123456", pem)
