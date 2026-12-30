"""CustomRuleEngine regression tests (2026-12-30 audit).

Locks down the two bugs found while seeding the customer-data pack:
  * id generation was second-granularity timestamps -> rapid creates
    collided and SILENTLY overwrote each other (18 seeded, 1 survived)
  * _load_rules passed raw JSON dicts into the dataclass -> enums/dates
    stayed strings after a restart, breaking every .value/.isoformat()
    consumer, and one corrupt rule could kill the whole load
"""
import json
import sys
from datetime import datetime
from pathlib import Path

SAS_SRC = Path(__file__).resolve().parents[2] / "security-audit-service" / "src"
if str(SAS_SRC) not in sys.path:
    sys.path.insert(0, str(SAS_SRC))

from security_audit.detection.custom_rules import (  # noqa: E402
    CustomRuleEngine, RuleSeverity, RuleStatus, TriggerType,
)


def _engine(tmp_path):
    return CustomRuleEngine(storage_path=str(tmp_path / "rules.json"))


def _rule(i):
    return {"name": f"R{i}", "status": "enabled", "severity": "high",
            "trigger_type": "pattern_match", "pattern": rf"\bR{i}-123\b",
            "tags": ["pii"], "is_enabled": True}


def test_burst_creates_do_not_overwrite(tmp_path):
    """The seeding bug: 18 rules created within one second all shared an
    id and each overwrote the last - only 1 survived. Now all must stay."""
    eng = _engine(tmp_path)
    for i in range(6):
        eng.create_rule(_rule(i))
    assert len(eng.rules) == 6, "same-second id collision overwrote rules"
    data = json.loads((tmp_path / "rules.json").read_text(encoding="utf-8"))
    assert len(data["rules"]) == 6
    ids = [r["id"] for r in data["rules"]]
    assert len(set(ids)) == 6


def test_reload_roundtrip_restores_types(tmp_path):
    """After a restart (fresh engine instance), enums/dates must be real
    runtime types again - the .value/.isoformat() crash class."""
    eng = _engine(tmp_path)
    eng.create_rule(_rule(1))
    eng2 = _engine(tmp_path)
    assert len(eng2.rules) == 1
    rule = next(iter(eng2.rules.values()))
    assert isinstance(rule.status, RuleStatus)
    assert isinstance(rule.severity, RuleSeverity)
    assert isinstance(rule.trigger_type, TriggerType)
    assert isinstance(rule.created_at, datetime)
    # serialization still works after reload
    d = eng2._rule_to_dict(rule)
    assert d["status"] == "enabled" and d["severity"] == "high"
    assert isinstance(d["created_at"], str)


def test_corrupt_rule_skipped_without_losing_file(tmp_path):
    p = tmp_path / "rules.json"
    p.write_text(json.dumps({"rules": [
        _rule(1),
        {"id": "bad", "name": "Bad", "status": "not_a_status",
         "severity": "high", "trigger_type": "pattern_match",
         "pattern": "X", "tags": [], "is_enabled": True},
    ]}), encoding="utf-8")
    eng = _engine(tmp_path)
    assert len(eng.rules) == 1  # corrupt one skipped honestly, good one kept


def test_invalid_pattern_rule_skipped_on_load(tmp_path):
    p = tmp_path / "rules.json"
    p.write_text(json.dumps({"rules": [
        {"id": "bad-regex", "name": "Bad", "status": "enabled",
         "severity": "high", "trigger_type": "pattern_match",
         "pattern": "[unclosed", "tags": [], "is_enabled": True},
    ]}), encoding="utf-8")
    eng = _engine(tmp_path)
    assert len(eng.rules) == 0  # uncompilable pattern -> honest skip
