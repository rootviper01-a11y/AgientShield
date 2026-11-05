"""
Dependency floor guard for the 2026 Starlette/anyio advisories.

Why this is a test and not a ticket comment: ``pip-audit`` reported seven
advisories against starlette 0.41.3 (PYSEC-2026-161/248/249/1941/1942/2280/2281,
first cleared end to end in 1.3.1) and two against anyio 4.7.0. A framework
re-mix - a FastAPI bump that widens its transitive starlette range, or a lockfile
regenerated from a stale cache - reinstalls a vulnerable release silently while
every functional test still passes.

So the floor is asserted from both sides: pyproject must declare the patched
release, and the environment running the tests must actually be at or above it.

The removed ``python-jose`` dependency is checked too - its transitive ``ecdsa``
has no fixed release, so an importable ``jose``/``ecdsa`` means it crept back in.
"""

from __future__ import annotations

import importlib.util
import tomllib
from importlib.metadata import version
from pathlib import Path

import pytest

PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"

# package -> (lowest advisory-free release, exact declaration in pyproject)
FLOORS: dict[str, tuple[str, str]] = {
    "fastapi": ("0.162.0", "fastapi==0.162.0"),
    "python-multipart": ("0.0.31", "python-multipart==0.0.31"),
    "starlette": ("1.3.1", "starlette==1.3.1"),
}

ANYIO_FLOOR = "4.14.2"
UNPATCHABLE_PACKAGES = ("jose", "ecdsa")


def _project() -> dict[str, object]:
    document = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    project = document["project"]
    assert isinstance(project, dict)
    return project


def _release_tuple(release: str) -> tuple[int, ...]:
    """Numeric compare without pulling in `packaging` as a test-only dependency."""
    return tuple(int(part) for part in release.split(".") if part.isdigit())


@pytest.mark.parametrize("package", sorted(FLOORS))
def test_pyproject_declares_the_patched_release(package: str) -> None:
    """
    starlette is declared directly, not left as FastAPI's transitive edge.

    FastAPI requires ``starlette>=0.46.0`` with no upper bound, so any FastAPI
    release can move the web framework underneath the gateway unless the app pins
    the advisory-free version itself.
    """
    declared = _project()["dependencies"]
    assert isinstance(declared, list)
    floor, declaration = FLOORS[package]
    assert declaration in declared, f"{package} must stay pinned to {floor} or newer"


@pytest.mark.parametrize("package", sorted(FLOORS))
def test_installed_release_is_at_or_above_the_floor(package: str) -> None:
    floor = FLOORS[package][0]
    installed = version(package)
    assert _release_tuple(installed) >= _release_tuple(
        floor
    ), f"{package} {installed} is below the advisory-free {floor}"


def test_anyio_is_declared_as_a_security_floor() -> None:
    """
    anyio is a transitive of fastapi/starlette as well as a dev dependency, so an
    exact pin would fight the framework's own range; a ``>=`` keeps the floor
    without locking the resolver.
    """
    optional = _project()["optional-dependencies"]
    assert isinstance(optional, dict)
    dev = optional["dev"]
    assert isinstance(dev, list)
    floors = [spec for spec in dev if spec.startswith("anyio>=")]
    assert floors, "anyio must be declared as a range with a security floor"
    declared_floor = floors[0].split(">=", 1)[1]
    assert _release_tuple(declared_floor) >= _release_tuple(ANYIO_FLOOR)
    installed = version("anyio")
    assert _release_tuple(installed) >= _release_tuple(
        ANYIO_FLOOR
    ), f"anyio {installed} is below the advisory-free {ANYIO_FLOOR}"


def test_no_unpatchable_crypto_packages_are_importable() -> None:
    """python-jose was unused, and its ecdsa dependency has no fixed release."""
    for package in UNPATCHABLE_PACKAGES:
        assert importlib.util.find_spec(package) is None, f"{package} crept back into the env"
