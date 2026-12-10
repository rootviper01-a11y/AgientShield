"""Trusted-proxy-aware client IP resolution.

The socket peer is the only address an attacker cannot forge. Forwarding headers
are honoured exclusively when that peer is an explicitly configured trusted proxy,
and only the rightmost untrusted entry of the chain is used. With no trusted proxy
configured (the default) every forwarding header is ignored.

``Forwarded`` is deliberately not parsed: honouring a second header format would
double the attack surface for no benefit, since a proxy that can be trusted to set
``X-Forwarded-For`` can be configured to set it. A forged ``Forwarded`` header
therefore has no effect on the resolved address.

The result is always a normalized IP address or ``None`` — never a raw header
fragment. Returning arbitrary text would let a caller mint unbounded Redis
rate-limit keys, poison ``caller_ip`` in the audit trail, and evade IP-scoped ABAC
conditions.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache

from fastapi import Request

from app.config import get_settings

__all__ = ["client_ip"]

# Bounds on attacker-influenced input. A chain longer than this is treated as
# abusive and resolution falls back to the socket peer.
_MAX_CHAIN_ENTRIES = 20
_MAX_HEADER_CHARS = 2048
_MAX_IP_CHARS = 45

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@lru_cache(maxsize=8)
def _trusted_networks(entries: tuple[str, ...]) -> tuple[_Network, ...]:
    # Settings validation guarantees every entry parses; strict=False accepts a
    # bare proxy address as a host route.
    return tuple(ipaddress.ip_network(entry, strict=False) for entry in entries)


def _normalize(value: str) -> str | None:
    text = value.strip()
    if not text or len(text) > _MAX_IP_CHARS:
        return None
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return None


def _is_trusted(address: str, networks: tuple[_Network, ...]) -> bool:
    parsed = ipaddress.ip_address(address)
    return any(parsed in network for network in networks)


def _forwarded_chain(request: Request) -> list[str]:
    # Repeated headers are concatenated per RFC 9110 rather than letting the first
    # occurrence silently win.
    values = request.headers.getlist("x-forwarded-for")
    if not values:
        return []
    joined = ",".join(values)
    if len(joined) > _MAX_HEADER_CHARS:
        return []
    return [part for part in (piece.strip() for piece in joined.split(",")) if part]


def client_ip(request: Request) -> str | None:
    """Return the caller IP, trusting forwarding headers only from trusted proxies."""
    peer = _normalize(request.client.host) if request.client and request.client.host else None
    if peer is None:
        return None

    networks = _trusted_networks(tuple(get_settings().trusted_proxies))
    if not networks or not _is_trusted(peer, networks):
        return peer

    chain = _forwarded_chain(request)
    if not chain or len(chain) > _MAX_CHAIN_ENTRIES:
        return peer

    # Walk right to left: each trusted proxy appends the address it received the
    # request from, so the first untrusted entry is the originating client.
    for entry in reversed(chain):
        candidate = _normalize(entry)
        if candidate is None:
            # A malformed entry breaks the chain of custody; anything to its left
            # is unverifiable, so fall back to the peer we can actually trust.
            return peer
        if not _is_trusted(candidate, networks):
            return candidate
    return peer
