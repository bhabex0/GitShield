"""Deterministic calibration and context tests for risk scoring."""
from datetime import datetime, timezone

import pytest

from scanner.risk_scorer import RiskScorer


NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
RECENT = "2026-01-15T11:00:00Z"
OLD = "2025-01-01T00:00:00Z"


def _finding(severity="medium", rule_id="GENERIC-SECRET", rule_name="Generic Secret"):
    return {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "category": "secret",
        "severity": severity,
        "first_seen_at": RECENT,
        "verified_live": False,
        "verification_status": "revoked",
        "file_path": "tests/example.txt",
    }


def test_calibrated_minimum_and_maximum_are_zero_and_one_hundred():
    scorer = RiskScorer(now=NOW)
    minimum = _finding(
        severity="low", rule_id="PII-EMAIL", rule_name="PII Email"
    )
    minimum["category"] = "pii"

    maximum = _finding(
        severity="critical", rule_id="SEC-001", rule_name="AWS Access Key"
    )
    maximum.update({
        "first_seen_at": OLD,
        "verified_live": True,
        "verification_status": "live",
        "dark_web": {"matches": [{"indicator_id": "ti-1"}]},
        "nhi": {"criticality": "critical"},
        "file_path": "config/production.env",
    })

    minimum_score = scorer.score_finding(minimum)
    maximum_score = scorer.score_finding(maximum)

    assert minimum_score.total_score == 0
    assert minimum_score.risk_level == "low"
    assert maximum_score.total_score == 100
    assert maximum_score.risk_level == "critical"
    assert sum(maximum_score.factors.values()) == 100
    assert maximum_score.factors == {
        "severity": 35,
        "credential": 20,
        "exposure": 10,
        "verification": 15,
        "darkweb": 10,
        "nhi": 5,
        "file": 5,
    }


@pytest.mark.parametrize(
    ("finding", "expected_score", "expected_level"),
    [
        (_finding(
            severity="low", rule_id="PII-EMAIL", rule_name="PII Email"
        ), 0, "low"),
        (_finding(severity="medium"), 25, "medium"),
        (_finding(severity="high"), 35, "medium"),
        (_finding(
            severity="critical", rule_id="AWS-ACCESS-KEY", rule_name=""
        ), 55, "high"),
    ],
)
def test_representative_scores_are_deterministic(finding, expected_score, expected_level):
    first = RiskScorer(now=NOW).score_finding(finding)
    second = RiskScorer(now=NOW).score_finding(finding)
    assert first == second
    assert first.total_score == expected_score
    assert first.risk_level == expected_level


def test_findings_can_reach_every_risk_band():
    scorer = RiskScorer(now=NOW)
    low = _finding(severity="low", rule_id="PII-EMAIL", rule_name="PII Email")

    medium = _finding(severity="medium")

    high = _finding(severity="high")
    high.update({"verified_live": True, "verification_status": "live"})

    critical = _finding(
        severity="critical", rule_id="SEC-001", rule_name="AWS Access Key"
    )
    critical.update({
        "verified_live": True,
        "verification_status": "live",
        "file_path": "production/settings.py",
    })

    assert (scorer.score_finding(low).total_score, scorer.score_finding(low).risk_level) == (0, "low")
    assert (scorer.score_finding(medium).total_score, scorer.score_finding(medium).risk_level) == (25, "medium")
    assert (scorer.score_finding(high).total_score, scorer.score_finding(high).risk_level) == (50, "high")
    assert (scorer.score_finding(critical).total_score, scorer.score_finding(critical).risk_level) == (75, "critical")


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (0, "low"), (24, "low"),
        (25, "medium"), (49, "medium"),
        (50, "high"), (74, "high"),
        (75, "critical"), (100, "critical"),
    ],
)
def test_every_band_boundary(score, level):
    assert RiskScorer._score_to_level(score) == level


@pytest.mark.parametrize(
    ("rule_id", "rule_name", "expected"),
    [
        ("AWS_ACCESS_KEY", "", 20),
        ("aws-access-key", "", 20),
        ("SEC-001", "AWS Access Key", 20),
        ("GITHUB-TOKEN", "", 20),
        ("SEC-004", "GitHub Token", 20),
        ("GENERIC-PRIVATE-KEY", "", 20),
    ],
)
def test_rule_ids_and_names_use_the_same_normalized_vocabulary(
    rule_id, rule_name, expected
):
    finding = _finding(rule_id=rule_id, rule_name=rule_name)
    assert RiskScorer(now=NOW).score_finding(finding).factors["credential"] == expected


def test_verified_live_and_not_checked_have_distinct_scores():
    scorer = RiskScorer(now=NOW)
    finding = _finding()

    not_checked = scorer.score_finding({
        **finding, "verified_live": False, "verification_status": "not_checked"
    })
    explicit_false = {**finding, "verified_live": False}
    explicit_false.pop("verification_status")
    explicit_false_score = scorer.score_finding(explicit_false)
    confirmed_dead = scorer.score_finding({
        **finding, "verified_live": False, "verification_status": "revoked"
    })
    verified_live = scorer.score_finding({
        **finding, "verified_live": True, "verification_status": "live"
    })

    assert explicit_false_score.factors["verification"] == 0
    assert confirmed_dead.factors["verification"] == 0
    assert not_checked.factors["verification"] == 7
    assert verified_live.factors["verification"] == 15
    assert verified_live.total_score > not_checked.total_score > confirmed_dead.total_score


def test_dark_web_and_nhi_finding_and_context_fields_are_effective():
    scorer = RiskScorer(now=NOW)
    finding = _finding()
    base = scorer.score_finding(finding)

    enriched_finding = scorer.score_finding({
        **finding,
        "dark_web_matches": [{"indicator_id": "ti-1"}],
        "nhi_criticality": "high",
    })
    enriched_context = scorer.score_finding(
        finding,
        context={
            "dark_web": {"correlated": True},
            "nhi": {"criticality": "critical"},
        },
    )

    assert enriched_finding.factors["darkweb"] == 10
    assert enriched_finding.factors["nhi"] == 4
    assert enriched_finding.total_score == base.total_score + 14
    assert enriched_context.factors["darkweb"] == 10
    assert enriched_context.factors["nhi"] == 5
    assert enriched_context.total_score == base.total_score + 15


def test_per_finding_context_does_not_leak_to_other_findings():
    scorer = RiskScorer(now=NOW)
    matched = {**_finding(), "id": 10, "finding_fingerprint": "fp-10"}
    other = {**_finding(), "id": 11, "finding_fingerprint": "fp-11"}
    context = {
        "dark_web_correlations": {
            "fp-10": {"match_count": 1},
        },
        "nhi_credentials": {
            "fp-10": {"criticality": "critical"},
        },
    }

    matched_score = scorer.score_finding(matched, context)
    other_score = scorer.score_finding(other, context)

    assert matched_score.factors["darkweb"] == 10
    assert matched_score.factors["nhi"] == 5
    assert other_score.factors["darkweb"] == 0
    assert other_score.factors["nhi"] == 0


def test_score_batch_passes_context_to_each_finding():
    scorer = RiskScorer(now=NOW)
    findings = [_finding(), _finding()]
    context = {"dark_web_correlated": True, "nhi_criticality": "critical"}

    scored = scorer.score_batch(findings, context)

    assert len(scored) == 2
    assert all(score.factors["darkweb"] == 10 for _, score in scored)
    assert all(score.factors["nhi"] == 5 for _, score in scored)
