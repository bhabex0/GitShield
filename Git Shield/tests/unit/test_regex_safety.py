"""Regex safety regression tests (2026-12-31 spin-lock incident).

The monitored inventory's exploitdb_ repo contains
exploits/multiple/dos/1937.html: 500,639 bytes on ONE 500K-char line. Three
scan workers died on that single blob (100% CPU, zero progress, no logs) -
every scheduled scan would have deadlocked the whole pipeline.

Bisect found two catastrophic-backtracking patterns:
  * CUS-002 Email Address:  [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}
    - unbounded overlapping classes: every start position re-scans the run
    (quadratic-to-exponential on long lines).
  * COMP-001 Internal Domain:  ([a-z0-9-]+\\.)*internal\\.company\\.example
    - the classic (x+)* nested-quantifier exponential killer.

Both are now RFC-bounded / flattened (bounded quantifiers keep detection
semantics: local<=64, domain<=255, TLD<=63 per RFC; subdomain labels <=9).
These tests lock BOTH properties: bounded runtime on pathological input and
preserved correctness on real input. The synthetic inputs below are the
bounded equivalents of the incident blob (kept small enough for a test).
"""
import re
import time
from pathlib import Path

import pytest

from src.main import load_config
from src.scanner.detector import detect_text

CFG = Path(__file__).resolve().parents[2] / "src" / "config.example.yaml"

# Synthetic pathological inputs (see module docstring).
# Long run of email-local-part chars, then @, then a long run of domain
# chars ending in an INVALID tld shape -> the old pattern backtracked its
# way through hundreds of thousands of positions at every start.
EMAIL_PATHOLOGICAL = ("q1.w2_e3%r+4" * 12000) + "@" + ("sub-do.main" * 12000) + ".x9"
# Long run of label chars with NO dots, ending in a near-miss literal
# ("examplX") -> the old (x+)* pattern backtracked exponentially per start.
DOMAIN_PATHOLOGICAL = ("a1-b2" * 12000) + "internal.company.examplX"

VULNERABLE_SIGNATURES = [
    # (file, signature) - the old unbounded/nested shapes must be gone from
    # every tracked config + the advanced detector (both YAML quoting styles).
    ("src/config.yaml", r"([a-z0-9-]+\\.)*internal"),
    ("src/config.yaml", r"[A-Za-z0-9._%+-]+@"),
    ("src/config.example.yaml", r"([a-z0-9-]+\\.)*internal"),
    ("src/config.example.yaml", r"[A-Za-z0-9._%+-]+@"),
    ("helm/files/config.yaml", r"([a-z0-9-]+\.)*internal"),
    ("helm/files/config.yaml", r"[A-Za-z0-9._%+-]+@"),
    ("k8s/configmap.yaml", r"([a-z0-9-]+\.)*internal"),
    ("k8s/configmap.yaml", r"[A-Za-z0-9._%+-]+@"),
    ("src/scanner/advanced_detector.py", r"([a-z0-9-]+\\.)*internal"),
    ("src/scanner/advanced_detector.py", r"[A-Za-z0-9._%+-]+@"),
]


@pytest.fixture(scope="module")
def rules_and_allowlist():
    cfg = load_config(str(CFG))
    det = cfg.get("detection", {})
    return det.get("rules", []), det.get("allowlist", [])


def _by_id(rules, rule_id):
    return next((r for r in rules if str(r.get("id")) == rule_id), None)


# --------------------------------------------------------------------------
# Bounded runtime on pathological input (the incident class)
# --------------------------------------------------------------------------

def test_email_pattern_bounded_on_pathological_input(rules_and_allowlist):
    rules, _ = rules_and_allowlist
    rule = _by_id(rules, "CUS-002")
    assert rule, "CUS-002 must exist in the config"
    pat = rule["pattern"]
    t0 = time.time()
    matches = list(re.finditer(pat, EMAIL_PATHOLOGICAL,
                               re.IGNORECASE | re.MULTILINE))
    elapsed = time.time() - t0
    assert elapsed < 10.0, (
        f"CUS-002 took {elapsed:.1f}s on pathological input - "
        f"backtracking is NOT bounded (the spin-lock class is back)")
    assert len(matches) >= 1, "the fixed pattern must still find emails"


def test_domain_pattern_bounded_on_pathological_input(rules_and_allowlist):
    rules, _ = rules_and_allowlist
    rule = _by_id(rules, "COMP-001")
    assert rule, "COMP-001 must exist in the config"
    pat = rule["pattern"]
    t0 = time.time()
    matches = list(re.finditer(pat, DOMAIN_PATHOLOGICAL,
                               re.IGNORECASE | re.MULTILINE))
    elapsed = time.time() - t0
    assert elapsed < 10.0, (
        f"COMP-001 took {elapsed:.1f}s on pathological input - "
        f"backtracking is NOT bounded (the spin-lock class is back)")
    # near-miss tail ("examplX") must NOT match - literal integrity kept
    assert len(matches) == 0


def test_full_ruleset_bounded_on_pathological_content(rules_and_allowlist):
    """The WHOLE rule set (68 rules) must complete on pathological content -
    this catches any future rule reintroducing the class, not just these two."""
    rules, allowlist = rules_and_allowlist
    t0 = time.time()
    detect_text(EMAIL_PATHOLOGICAL + DOMAIN_PATHOLOGICAL, "big.txt",
                rules, allowlist, include_raw=True)
    elapsed = time.time() - t0
    assert elapsed < 30.0, (
        f"full detect_text took {elapsed:.1f}s on ~480KB pathological "
        f"content - some rule backtracks unboundedly")


# --------------------------------------------------------------------------
# Preserved detection correctness
# --------------------------------------------------------------------------

def test_email_detection_still_works(rules_and_allowlist):
    rules, allowlist = rules_and_allowlist
    text = ("contact: john.doe+news@sub.corp.example.com or admin@b.co "
            "please update the records")
    dets = detect_text(text, "config.py", rules, allowlist, include_raw=True)
    raws = {d.get("raw_match") for d in dets if d["rule_id"] == "CUS-002"}
    assert "john.doe+news@sub.corp.example.com" in raws
    assert "admin@b.co" in raws


def test_internal_domain_detection_still_works(rules_and_allowlist):
    rules, allowlist = rules_and_allowlist
    text = ("DB_HOST=db.internal.company.example; also bare "
            "internal.company.example referenced in docs")
    dets = detect_text(text, "app.conf", rules, allowlist, include_raw=True)
    raws = [str(d.get("raw_match") or "") for d in dets
            if d["rule_id"] == "COMP-001"]
    assert any("db.internal.company.example" in r for r in raws), \
        "subdomain form must still match"
    assert any(r.strip() == "internal.company.example" for r in raws), \
        "bare form must still match"


# --------------------------------------------------------------------------
# Runtime timeout guard (the class-level fix): a pathological rule - even one
# the regex engine cannot optimize - is skipped honestly instead of
# deadlocking the scan.
# --------------------------------------------------------------------------

def test_timeout_guard_skips_pathological_rule():
    from src.scanner import detector as det_mod
    if not det_mod._HAS_TIMEOUT_ENGINE:
        pytest.skip("needs the 'regex' module for the timeout guard")
    # This shape resisted even the regex engine (>5s in testing) - it is the
    # guard's stress test. The 2s per-rule budget must cut it loose.
    bad_rule = {"id": "BAD-PATHOLOGICAL", "name": "pathological",
                "category": "test", "severity": "low",
                "pattern": r"(?i)\b(?:[a-z0-9-]+\.)+(?:internal|corp|intra|private|local)\b"}
    good_rule = {"id": "GOOD-RULE", "name": "good",
                 "category": "secret", "severity": "high",
                 "pattern": r"secret[_-]?key\s*[:=]\s*\S+"}
    content = ("sub-do.main" * 8000) + " secret_key=abc123def456ghi"
    t0 = time.time()
    dets = det_mod.detect_text(content, "big.txt", [bad_rule, good_rule])
    elapsed = time.time() - t0
    assert elapsed < 15.0, (
        f"detect_text took {elapsed:.1f}s - the timeout guard did not cut "
        f"the pathological rule loose")
    # the good rule still detected; the bad one was skipped (or matched
    # nothing) - either way the scan moved on
    assert any(d["rule_id"] == "GOOD-RULE" for d in dets)


# --------------------------------------------------------------------------
# The vulnerable shapes must be gone from every tracked config
# --------------------------------------------------------------------------

@pytest.mark.parametrize("relpath,signature", VULNERABLE_SIGNATURES)
def test_no_vulnerable_pattern_shapes_remain(relpath, signature):
    root = Path(__file__).resolve().parents[2]
    path = root / relpath
    if not path.exists():
        # src/config.yaml is the gitignored LIVE config: audited wherever it
        # exists (local/production), gracefully skipped in CI checkouts
        # (the tracked templates in VULNERABLE_SIGNATURES still gate CI).
        pytest.skip(f"{relpath} not present (gitignored live config)")
    text = path.read_text(encoding="utf-8")
    assert signature not in text, (
        f"{relpath} still contains the vulnerable shape {signature!r}")
