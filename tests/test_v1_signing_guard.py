"""Python v1 signing guard.

The frozen ``constitution_sig_v1`` form does not sign CLI/API permissions or
composition. New v1 signing must refuse a constitution carrying them, and a v1
signature must not be trusted to cover them. Genuine historical v1 policies
and v2 signing are unchanged.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from sanna.constitution import (
    SannaV1SigningError,
    constitution_to_signable_dict,
    load_constitution,
    sections_unsigned_by_v1,
    sign_constitution,
)
from sanna.crypto import generate_keypair, sign_constitution_full, verify_constitution_full
from sanna.hashing import canonical_json_bytes

_REPO = Path(__file__).resolve().parent.parent
_HISTORICAL = _REPO / "spec" / "fixtures" / "constitutions" / "minimal.yaml"
_HISTORICAL_PUB = _REPO / "spec" / "fixtures" / "keypairs" / "test-author.pub"
_FIXTURES = _REPO / "tests" / "constitutions"

_SECTIONS = ("cli_permissions", "api_permissions", "composition")


def _extra_section(name: str):
    if name == "composition":
        return {"escalation_visibility": "suppressed"}
    source = {"cli_permissions": "cli-test.yaml", "api_permissions": "api-test.yaml"}[name]
    return yaml.safe_load((_FIXTURES / source).read_text())[name]


def _historical_plus(tmp_path: Path, section: str) -> Path:
    """The genuine v1 fixture with one benign extra policy section added."""
    data = yaml.safe_load(_HISTORICAL.read_text())
    data[section] = _extra_section(section)
    path = tmp_path / "constitution.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return path


def _v1_bytes(constitution) -> bytes:
    return canonical_json_bytes(constitution_to_signable_dict(constitution, signing_version=1))


def _cli(main, *argv) -> int:
    with patch.object(sys, "argv", ["sanna", *argv]):
        return main()


def test_historical_v1_fixture_still_verifies():
    const = load_constitution(_HISTORICAL)
    assert const.provenance.signature.scheme == "constitution_sig_v1"
    assert sections_unsigned_by_v1(const) == []
    assert verify_constitution_full(const, _HISTORICAL_PUB) is True


@pytest.mark.parametrize("section", _SECTIONS)
def test_v1_signature_does_not_vouch_for_extra_policy(tmp_path, section):
    const = load_constitution(_historical_plus(tmp_path, section))
    genuine = load_constitution(_HISTORICAL)

    # Protocol bytes unchanged: v1 omits exactly this section, v2 signs it.
    assert _v1_bytes(const) == _v1_bytes(genuine)
    v2 = constitution_to_signable_dict(const, signing_version=2)
    assert [k for k in v2 if k not in constitution_to_signable_dict(const, 1)] == [section]
    assert sections_unsigned_by_v1(const) == [section]

    # The signature matches the bytes, yet the unsigned rules are not trusted.
    assert verify_constitution_full(const, _HISTORICAL_PUB) is False


@pytest.mark.parametrize("section", _SECTIONS)
@pytest.mark.parametrize("entry", ["sign_constitution", "sign_constitution_full"])
def test_v1_signing_refused_without_mutation_or_write(tmp_path, entry, section):
    priv, _ = generate_keypair(tmp_path / "keys")
    path = _historical_plus(tmp_path, section)
    original = path.read_bytes()
    const = load_constitution(path)
    before = copy.deepcopy(const)

    with pytest.raises(SannaV1SigningError, match=f"{section}.*signing_version=2") as exc:
        if entry == "sign_constitution":
            sign_constitution(const, private_key_path=str(priv), signing_version=1)
        else:
            sign_constitution_full(const, str(priv), signing_version=1)

    assert isinstance(exc.value, ValueError)
    assert const == before
    assert path.read_bytes() == original


def test_v1_signing_of_historical_shape_still_works(tmp_path):
    priv, pub = generate_keypair(tmp_path / "keys")
    signed = sign_constitution(
        load_constitution(_HISTORICAL), private_key_path=str(priv), signing_version=1,
    )
    assert signed.provenance.signature.scheme == "constitution_sig_v1"
    assert verify_constitution_full(signed, str(pub)) is True


def test_cli_fresh_v2_round_trip_signs_extra_policy(tmp_path, capsys):
    from sanna.cli import main_sign_constitution, main_verify_constitution

    priv, pub = generate_keypair(tmp_path / "keys")
    path = _historical_plus(tmp_path, "cli_permissions")
    authored = load_constitution(path).cli_permissions

    assert _cli(main_sign_constitution, str(path), "--private-key", str(priv)) == 0
    signed = load_constitution(path)
    assert signed.provenance.signature.scheme == "constitution_sig_v2"
    assert signed.cli_permissions == authored
    assert _cli(main_verify_constitution, str(path), "--public-key", str(pub)) == 0
    assert "Signature: VALID" in capsys.readouterr().out


def test_cli_verify_names_unsigned_v1_sections(tmp_path, capsys):
    from sanna.cli import main_verify_constitution

    path = _historical_plus(tmp_path, "api_permissions")
    assert _cli(main_verify_constitution, str(path), "--public-key", str(_HISTORICAL_PUB)) == 1
    err = capsys.readouterr().err
    assert "constitution_sig_v1 does not cover api_permissions" in err
    assert "constitution_sig_v2" in err
