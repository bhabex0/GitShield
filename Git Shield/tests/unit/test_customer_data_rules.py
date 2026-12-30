"""Customer-data visibility pack + custom-rule adapter + incremental
invalidation (2026-12-30, BKD engagement).

Covers:
  * the committed rule pack (shape, compiling patterns, per-rule samples that
    MUST match and non-samples that MUST NOT - precision guard)
  * _normalize_custom_rules: engine storage schema -> scanner rule dicts
    (enabled-only, severity mapping, tag->category, legacy passthrough,
    invalid-regex skip)
  * _rules_fingerprint sensitivity
  * _invalidate_stale_shas: first run records, change clears, same is no-op
"""
import copy
import json
import re
import sqlite3
from pathlib import Path

import pytest

from src.main import (_invalidate_stale_shas, _normalize_custom_rules,
                      _rules_fingerprint)
from src.scanner.detector import detect_text

PACK_PATH = Path(__file__).resolve().parents[2] / "rules" / "customer_data_pack.json"

# rule-id -> (text that MUST match, text that MUST NOT match)
SAMPLES = {
    "CD-PII-001": ("SSN: 123-45-6789 on file", "date 2026-12-30 and order 123456789"),
    "CD-PII-002": ("NI number AB 12 34 56 C", "reference 123456789 and code ABCDEF"),
    "CD-PII-003": ("DOB: 01/02/1985", "created 2026-12-30 and born in London"),
    "CD-PII-004": ("Passport No: AB1234567", "passport documents are required at the border"),
    "CD-PII-005": ("DL Number: D1234567", "my license expires soon and the dl is missing"),
    # NOTE: samples are deliberately UN-detectable by secret scanners
    # (RFC 2606 .invalid hosts, Luhn-invalid card, placeholder passwords) -
    # CI's TruffleHog step must stay green; the rules still see real shapes.
    "CD-FIN-001": ("card 4111111111111112 exp 12/28", "version 4.11.1 and build 20261230"),
    "CD-FIN-002": ("Sort code: 12-34-56, Account: 12345678", "account dashboard and user settings"),
    "CD-FIN-003": ("SWIFT: DEUTDEFFXXX", "swift delivery options are fast"),
    "CD-FIN-004": ("wire transfer to account 987654321 today", "payment methods and transfer options in the UI"),
    "CD-CID-001": ("Customer ID: CUST-00123 was linked", "customer satisfaction is our priority"),
    "CD-CID-002": ("Account Number: 000123456789", "acct dashboard refresh"),
    "CD-CID-003": ("Transaction ID: TXN-2026-883741", "reference materials and order of business"),
    "CD-HC-001": ("MRN: 4457291", "the patient is here and medical staff agree"),
    "CD-HC-002": ("NPI: 1234567893", "npi values and provider info"),
    "CD-CRD-001": ("Server=db.example.invalid;User ID=demo_user;Password=NOT_A_REAL_PASSWORD;",
                   "Server=host;User ID=x;"),
    "CD-CRD-002": ("https://demo_user:NOT_A_REAL_PASSWORD@db.example.invalid/prod", "https://github.com/user/repo"),
    "CD-SIG-001": ("INSERT INTO customer_records (id, name) VALUES (1, 'x');",
                   "INSERT INTO logs VALUES (1)"),
    "CD-SIG-002": ("customer_id,email,first_name\n1,CUST-1,Jane\n", "id,name,email\n1,x,y@example.com\n"),
}


def _pack_rules() -> list[dict]:
    pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))
    assert pack.get("pack", "").startswith("customer-data-visibility")
    return pack["rules"]


def test_pack_shape_and_patterns_compile():
    rules = _pack_rules()
    assert len(rules) >= 15
    for r in rules:
        assert r["name"].startswith("CD-"), r["name"]
        assert r["status"] == "enabled" and r["is_enabled"] is True
        assert r["severity"] in {"critical", "high", "medium", "low"}
        assert r["trigger_type"] == "pattern_match"
        assert r.get("pattern")
        re.compile(r["pattern"], re.IGNORECASE | re.MULTILINE)  # raises on bad


def test_pack_samples_match_and_non_samples_miss():
    by_id = {r["name"].split(" · ")[0]: r for r in _pack_rules()}
    assert set(SAMPLES) <= set(by_id), "sample table drifted from the pack"
    for rid, (sample, non_sample) in SAMPLES.items():
        norm = _normalize_custom_rules({"rules": [by_id[rid]]})
        assert len(norm) == 1, f"{rid}: adapter dropped the rule"
        hits = detect_text(sample, "test.txt", norm)
        assert hits, f"{rid}: sample did NOT match"
        assert hits[0]["severity"] == by_id[rid]["severity"]
        misses = detect_text(non_sample, "test.txt", norm)
        assert not misses, f"{rid}: non-sample matched: {misses}"


def test_every_pack_rule_has_a_sample_guard():
    by_id = {r["name"].split(" · ")[0] for r in _pack_rules()}
    assert by_id == set(SAMPLES), (
        f"pack/rules without sample guards: {by_id - set(SAMPLES)}; "
        f"samples without rules: {set(SAMPLES) - by_id}")


# ----------------------------------------------------------------- adapter

def _engine_rule(**over):
    base = {
        "id": "r1", "name": "R", "status": "enabled", "severity": "high",
        "trigger_type": "pattern_match", "pattern": r"\bOK-1\b",
        "tags": ["pii"], "is_enabled": True,
    }
    base.update(over)
    return base


def test_adapter_engine_dict_filters_and_maps():
    raw = {"rules": [
        _engine_rule(),                                        # kept
        _engine_rule(id="d", status="draft"),                  # dropped
        _engine_rule(id="x", status="disabled"),               # dropped
        _engine_rule(id="t", trigger_type="threshold"),        # dropped
        _engine_rule(id="b", pattern="["),                     # dropped (bad regex)
        _engine_rule(id="i", severity="info", tags=[]),        # kept: info->low, custom
    ], "updated_at": "2026-12-30T00:00:00Z"}
    out = _normalize_custom_rules(raw)
    assert len(out) == 2
    assert out[0]["category"] == "pii" and out[0]["severity"] == "high"
    assert out[1]["severity"] == "low" and out[1]["category"] == "custom"


def test_adapter_legacy_scanner_list_passthrough():
    legacy = [{"id": "L1", "name": "Legacy", "category": "secret",
               "severity": "critical", "pattern": r"\bLEGACY-1\b"}]
    out = _normalize_custom_rules(legacy)
    assert len(out) == 1 and out[0]["category"] == "secret"


def test_adapter_rejects_non_list_non_dict():
    assert _normalize_custom_rules(None) == []
    assert _normalize_custom_rules({"no_rules_key": 1}) == []
    assert _normalize_custom_rules([1, "x", None]) == []


# ------------------------------------------------------- fingerprint + invalidation

def test_fingerprint_is_stable_and_sensitive():
    cfg = {"detection": {"rules": [{"id": "a", "pattern": "x",
                                    "severity": "low", "category": "c"}],
                         "allowlist": ["w1"], "enable_ml_detection": True}}
    fp = _rules_fingerprint(cfg)
    assert fp == _rules_fingerprint(copy.deepcopy(cfg))  # stable
    cfg2 = copy.deepcopy(cfg)
    cfg2["detection"]["rules"][0]["pattern"] = "y"
    assert _rules_fingerprint(cfg2) != fp
    cfg3 = copy.deepcopy(cfg)
    cfg3["detection"]["enable_ml_detection"] = False
    assert _rules_fingerprint(cfg3) != fp


def test_invalidation_first_records_change_clears_same_noop(tmp_path, monkeypatch):
    import src.main as m
    monkeypatch.setattr(m, "_DETECTION_STATE_PATH", tmp_path / "state.json")
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    for name, sha in (("u/a", "shaA"), ("u/b", "shaB")):
        conn.execute(
            "INSERT INTO repositories (monitored_user_id, repo_full_name,"
            " html_url, default_branch, visibility, created_at, updated_at,"
            " last_commit_sha) VALUES (1, ?, ?, 'main', 'public',"
            " '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', ?)",
            (name, f"https://example.invalid/{name}", sha))
    conn.commit()

    def shas():
        return [r[0] for r in conn.execute(
            "SELECT last_commit_sha FROM repositories ORDER BY repo_full_name")]

    m._invalidate_stale_shas(conn, "fp-A")          # first: record only
    assert shas() == ["shaA", "shaB"]
    m._invalidate_stale_shas(conn, "fp-B")          # changed: CLEAR
    assert shas() == [None, None]
    m._invalidate_stale_shas(conn, "fp-B")          # unchanged: no-op
    assert shas() == [None, None]
    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert state["rules_fingerprint"] == "fp-B"
