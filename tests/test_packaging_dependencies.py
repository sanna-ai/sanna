"""Packaging regression: filelock is gateway-only, not a base reader dependency.

Checks the installed (or editable) ``sanna`` distribution metadata: the base
profile must not require ``filelock``; the ``[mcp]`` gateway profile must.
"""

from __future__ import annotations

from importlib.metadata import requires

from packaging.requirements import Requirement


def _names(extra: str) -> set[str]:
    reqs = [Requirement(r) for r in requires("sanna") or []]
    env = {"extra": extra}
    return {r.name.lower() for r in reqs if r.marker is None or r.marker.evaluate(env)}


def test_base_profile_excludes_filelock():
    assert "filelock" not in _names("")


def test_gateway_profile_includes_filelock_and_mcp():
    assert {"filelock", "mcp"} <= _names("mcp")
