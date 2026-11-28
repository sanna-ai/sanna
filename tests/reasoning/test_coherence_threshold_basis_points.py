"""Regression: glc_005 enforcement uses the signed basis-point threshold.

``score_threshold`` is hashed/signed as integer basis points
(``int(round(x * 10000))``).  Enforcement previously compared against the
raw float, so two constitutions with identical signed bytes (e.g. 0.6 and
0.60004 both sign as 6000) could produce different allow/deny outcomes.
These tests pin the evaluated threshold to the signed value on every
enforcement path: the judge pipeline and direct ``LLMCoherenceCheck`` use.
"""

from __future__ import annotations

import math

import pytest

from sanna.constitution import (
    _reasoning_config_to_dict,
    coherence_threshold_basis_points,
    compute_constitution_hash,
    effective_coherence_threshold,
    parse_constitution,
)
from sanna.reasoning.judge import BaseJudge, JudgeResult, JudgeVerdict
from sanna.reasoning.pipeline import ReasoningPipeline

JUSTIFICATION = "Archiving last quarter's report per the retention schedule"


class _FixedScoreJudge(BaseJudge):
    """Benign stub judge returning a fixed score (no network)."""

    def __init__(self, score: float):
        self._score = score

    async def evaluate(self, tool_name, arguments, justification,
                       invariant_id, constitution_context=None):
        return JudgeResult(
            score=self._score,
            verdict=JudgeVerdict.PASS,
            method="stub_judge",
            explanation="fixed score",
            latency_ms=0.0,
        )

    def provider_name(self) -> str:
        return "stub"


def _constitution(score_threshold):
    return parse_constitution({
        "sanna_constitution": "1.1",
        "identity": {"agent_name": "report-archiver", "domain": "testing"},
        "provenance": {
            "authored_by": "author@example.com",
            "approved_by": ["approver@example.com"],
            "approval_date": "2026-01-01",
            "approval_method": "manual-sign-off",
        },
        "boundaries": [{
            "id": "B001",
            "description": "Archive reports only",
            "category": "scope",
            "severity": "low",
        }],
        "version": "1.1",
        "reasoning": {
            "require_justification_for": ["must_escalate"],
            "on_check_error": "block",
            "checks": {
                "glc_005_llm_coherence": {
                    "enabled": True,
                    "enabled_for": ["must_escalate"],
                    "score_threshold": score_threshold,
                },
            },
        },
    })


def _signed_threshold_bp(constitution) -> int:
    signable = _reasoning_config_to_dict(constitution.reasoning, for_signing=True)
    return signable["checks"]["glc_005_llm_coherence"]["score_threshold"]


async def _evaluate(constitution, score):
    pipeline = ReasoningPipeline(constitution, judge=_FixedScoreJudge(score))
    result = await pipeline.evaluate(
        tool_name="archive_report",
        args={"report_id": "q3", "_justification": JUSTIFICATION},
        enforcement_level="must_escalate",
    )
    llm = [c for c in result.checks if c.check_id == "glc_005_llm_coherence"]
    assert len(llm) == 1
    return llm[0]


# ---------------------------------------------------------------------------
# Helper semantics
# ---------------------------------------------------------------------------


class TestHelpers:
    @pytest.mark.parametrize("value", [0.0, 0.5, 0.6, 0.65, 0.7, 0.75, 0.8,
                                       0.1234, 0.9999, 1.0, 0, 1])
    def test_legitimate_thresholds_unchanged(self, value):
        """<=4-decimal thresholds enforce the identical float as before."""
        assert effective_coherence_threshold(value) == value

    def test_matches_signing_quantization(self):
        for value in (0.6, 0.60004, 0.59996, 0.60005, 0.12345, 1.0):
            assert coherence_threshold_basis_points(value) == int(round(value * 10000))


# ---------------------------------------------------------------------------
# Pipeline (judge path)
# ---------------------------------------------------------------------------


class TestPipelineEnforcesSignedThreshold:
    @pytest.mark.asyncio
    async def test_equal_signed_bp_yield_equal_outcomes(self):
        """0.6 and 0.60004 sign identically and must enforce identically."""
        plain = _constitution(0.6)
        extra_precision = _constitution(0.60004)

        # Precondition: the signed policy bytes are identical.
        assert _signed_threshold_bp(plain) == _signed_threshold_bp(extra_precision) == 6000
        assert compute_constitution_hash(plain) == compute_constitution_hash(extra_precision)

        # A score between 0.6 and 0.60004 previously split the outcomes.
        score = 0.60002
        r_plain = await _evaluate(plain, score)
        r_extra = await _evaluate(extra_precision, score)
        assert r_plain.passed is True
        assert r_extra.passed is r_plain.passed

    @pytest.mark.asyncio
    @pytest.mark.parametrize("raw_threshold", [0.6, 0.60004, 0.59996])
    async def test_boundary_matches_signed_value(self, raw_threshold):
        """Evaluated threshold == signed basis points / 10000 exactly."""
        constitution = _constitution(raw_threshold)
        signed_bp = _signed_threshold_bp(constitution)
        assert signed_bp == 6000
        signed_threshold = signed_bp / 10000

        at = await _evaluate(constitution, signed_threshold)
        assert at.passed is True

        below = await _evaluate(constitution, math.nextafter(signed_threshold, 0.0))
        assert below.passed is False
        assert below.details["threshold_bp"] == signed_bp

    @pytest.mark.asyncio
    async def test_rounded_up_threshold_not_weakened(self):
        """0.59996 signs as 6000, so a 0.59998 score must fail (fail-closed)."""
        constitution = _constitution(0.59996)
        result = await _evaluate(constitution, 0.59998)
        assert result.passed is False
        assert result.details["threshold_bp"] == _signed_threshold_bp(constitution)

    @pytest.mark.asyncio
    async def test_non_numeric_programmatic_threshold_still_fails_closed(self):
        """Malformed direct-config threshold keeps the check_exception path."""
        constitution = _constitution(0.6)
        constitution.reasoning.checks["glc_005_llm_coherence"].score_threshold = "0.6"
        pipeline = ReasoningPipeline(constitution, judge=_FixedScoreJudge(0.9))
        result = await pipeline.evaluate(
            tool_name="archive_report",
            args={"report_id": "q3", "_justification": JUSTIFICATION},
            enforcement_level="must_escalate",
        )
        llm = [c for c in result.checks if c.check_id == "glc_005_llm_coherence"][0]
        assert llm.passed is False
        assert llm.details["error"] == "check_exception"
        assert llm.details["exception_type"] == "TypeError"


# ---------------------------------------------------------------------------
# Direct LLMCoherenceCheck (legacy / programmatic path)
# ---------------------------------------------------------------------------


class _FixedScoreClient:
    def __init__(self, score: float):
        self._score = score

    async def evaluate_coherence(self, tool_name, args, justification, timeout_ms):
        return self._score, None


def _direct_check(monkeypatch, threshold, score):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    from sanna.reasoning.checks import glc_005_coherence
    from sanna.reasoning.checks import LLMCoherenceCheck

    # Inject the deterministic fake via the module-local factory so construction
    # never builds a real HTTP client (httpx is optional and absent in the
    # minimal install).
    fake = _FixedScoreClient(score)
    monkeypatch.setattr(
        glc_005_coherence,
        "create_llm_client",
        lambda provider, api_key, model=None: fake,
    )

    check = LLMCoherenceCheck({"score_threshold": threshold})
    assert check.client is fake
    return check


class TestDirectCheckEnforcesSignedThreshold:
    @pytest.mark.asyncio
    async def test_equal_signed_bp_yield_equal_outcomes(self, monkeypatch):
        ctx = {"tool_name": "archive_report", "args": {"report_id": "q3"}}
        r_plain = await _direct_check(monkeypatch, 0.6, 0.60002).execute(JUSTIFICATION, ctx)
        r_extra = await _direct_check(monkeypatch, 0.60004, 0.60002).execute(JUSTIFICATION, ctx)
        assert r_plain.passed is True
        assert r_extra.passed is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize("raw_threshold", [0.6, 0.60004, 0.59996])
    async def test_boundary_matches_signed_value(self, monkeypatch, raw_threshold):
        signed_bp = _signed_threshold_bp(_constitution(raw_threshold))
        signed_threshold = signed_bp / 10000
        ctx = {"tool_name": "archive_report", "args": {"report_id": "q3"}}

        at = await _direct_check(monkeypatch, raw_threshold, signed_threshold).execute(
            JUSTIFICATION, ctx,
        )
        assert at.passed is True

        below = await _direct_check(
            monkeypatch, raw_threshold, math.nextafter(signed_threshold, 0.0),
        ).execute(JUSTIFICATION, ctx)
        assert below.passed is False
        assert below.details["threshold_bp"] == signed_bp

    def test_raw_attribute_preserved(self, monkeypatch):
        """Public score_threshold attribute keeps the configured value."""
        check = _direct_check(monkeypatch, 0.60004, 0.9)
        assert check.score_threshold == 0.60004
