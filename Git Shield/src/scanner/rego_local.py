"""Small, honest local evaluator for a subset of Rego policies.

This is used as a fallback when the external ``opa`` binary/server is not
available.  It intentionally supports only the simple rule shapes that
GitShield's built-in and natural-language generated policies use:

* ``deny { ... }`` / ``deny[msg] { ... }`` / ``warn`` / ``allow`` / ``monitor``
* condition lines using ``input.a.b == value``, ``!=``, ``in [...]``,
  ``not input.x`` and ``input.x`` truthiness, optionally joined with ``and``
* ``msg := "literal"`` or ``msg := sprintf("fmt", [input.a, ...])``
* ``default allow = true|false`` and ``allow = not deny``

Anything outside this subset is reported as unevaluated instead of silently
being treated as allowed or denied.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple


_BLOCK_RE = re.compile(
    r"(?m)^\s*(deny|warn|allow|monitor)(?:\[[^\]]*\])?\s*(?:\{([^}]*)\})?"
)
_DEFAULT_RE = re.compile(r"(?m)^\s*default\s+(deny|warn|allow)\s*=\s*(true|false)\b")
_ALLOW_NOT_DENY_RE = re.compile(r"(?m)^\s*allow\s*=\s*not\s+deny\b")


def _get_path(data: Any, path: str) -> Any:
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return None
            current = current[part]
        else:
            return None
    return current


def _split_conditions(body: str) -> List[str]:
    conditions: List[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("msg") and ":=" in line:
            continue
        # Split simple "a and b" conditions without breaking quoted strings.
        parts = re.split(r"\s+and\s+", line)
        conditions.extend(p.strip() for p in parts if p.strip())
    return conditions


def _parse_value(token: str) -> Any:
    token = token.strip()
    try:
        return json.loads(token)
    except Exception:
        if token == "true":
            return True
        if token == "false":
            return False
        if token in ("null", "nil"):
            return None
        return token.strip('"').strip("'")


def _eval_condition(condition: str, input_data: Dict[str, Any]) -> Optional[bool]:
    """Evaluate a single condition. Returns None when unsupported."""
    cond = condition.strip()
    if not cond:
        return True
    if cond == "true":
        return True
    if cond == "false":
        return False

    negate = False
    if cond.startswith("not "):
        negate = True
        cond = cond[4:].strip()

    m = re.fullmatch(r"(.+?)\s+in\s+(\[.*\])", cond)
    if m:
        left, right = m.group(1).strip(), m.group(2).strip()
        if not left.startswith("input."):
            return None
        try:
            values = json.loads(right)
        except Exception:
            return None
        result = _get_path(input_data, left[len("input."):]) in values
        return not result if negate else result

    m = re.fullmatch(r"(.+?)\s*(==|!=)\s*(.+)", cond)
    if m:
        left, op, right = m.group(1).strip(), m.group(2), m.group(3).strip()
        if not left.startswith("input."):
            return None
        actual = _get_path(input_data, left[len("input."):])
        expected = _parse_value(right)
        result = (actual == expected) if op == "==" else (actual != expected)
        return not result if negate else result

    if cond.startswith("input."):
        actual = _get_path(input_data, cond[len("input."):])
        result = bool(actual)
        return not result if negate else result

    return None


def _render_message(body: str, input_data: Dict[str, Any]) -> str:
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("msg") and ":=" in stripped:
            value = stripped.split(":=", 1)[1].strip()
            m = re.fullmatch(r'sprintf\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*\[(.*)\]\s*\)', value)
            if m:
                fmt = m.group(1).replace("\\n", "\n")
                args = [a.strip() for a in m.group(2).split(",") if a.strip()]
                rendered_args = []
                for arg in args:
                    if arg.startswith("input."):
                        rendered_args.append(_get_path(input_data, arg[len("input."):]))
                    else:
                        rendered_args.append(_parse_value(arg))
                try:
                    return fmt % tuple(rendered_args)
                except Exception:
                    return fmt
            if value.startswith('"') and value.endswith('"'):
                try:
                    return json.loads(value)
                except Exception:
                    return value.strip('"')
            return value
    return ""


def evaluate_rego(rego_text: str, input_data: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate ``rego_text`` against ``input_data``.

    Returns ``{"evaluated": bool, "results": [...], "defaults": {...},
    "unevaluated_conditions": [...]}``.  ``results`` contains dicts with
    ``decision`` (deny/warn/allow/monitor), ``message`` and ``matched``.
    """
    input_data = input_data or {}
    blocks = _BLOCK_RE.findall(rego_text or "")
    defaults = {"deny": False, "warn": False, "allow": False}
    explicit_defaults = set()
    for name, value in _DEFAULT_RE.findall(rego_text or ""):
        defaults[name] = value == "true"
        explicit_defaults.add(name)
    allow_not_deny = bool(_ALLOW_NOT_DENY_RE.search(rego_text or ""))

    results: List[Dict[str, Any]] = []
    unevaluated: List[str] = []
    matched_decisions = set()

    for decision, body in blocks:
        if not body:
            # e.g. "allow = not deny" lines are not matched by the block regex
            continue
        conditions = _split_conditions(body)
        if not conditions:
            conditions = ["true"]
        block_matched = True
        unsupported = False
        for condition in conditions:
            outcome = _eval_condition(condition, input_data)
            if outcome is None:
                unsupported = True
                unevaluated.append(condition)
                break
            if not outcome:
                block_matched = False
                break
        if unsupported:
            continue
        if block_matched:
            matched_decisions.add(decision)
            message = _render_message(body, input_data) or f"Policy {decision} matched"
            results.append({
                "decision": decision,
                "message": message,
                "matched": True,
            })

    evaluated = not unevaluated
    # Expose defaults for callers that need decision semantics.
    return {
        "evaluated": evaluated,
        "results": results,
        "defaults": defaults,
        "explicit_defaults": sorted(explicit_defaults),
        "allow_not_deny": allow_not_deny,
        "unevaluated_conditions": sorted(set(unevaluated)),
        "matched_decisions": sorted(matched_decisions),
    }


def summarize_decision(evaluation: Dict[str, Any]) -> Tuple[str, List[str], Dict[str, Any]]:
    """Collapse raw rego block results into a single decision.

    Returns ``(decision, messages, details)`` where decision is one of
    ``deny``, ``warn``, ``allow`` or ``review`` (when evaluation could not be
    completed because of unsupported Rego syntax).
    """
    if not evaluation.get("evaluated", False):
        return (
            "review",
            ["Policy uses Rego syntax not supported by the local evaluator; install OPA for full evaluation"],
            {"unevaluated_conditions": evaluation.get("unevaluated_conditions", [])},
        )

    results = evaluation.get("results", [])
    by_decision: Dict[str, List[str]] = {}
    for item in results:
        by_decision.setdefault(item["decision"], []).append(item["message"])

    if "deny" in by_decision:
        return "deny", by_decision["deny"], {}
    if "warn" in by_decision:
        return "warn", by_decision["warn"], {}
    if "monitor" in by_decision:
        return "allow", by_decision["monitor"], {"monitor": True}

    defaults = evaluation.get("defaults", {})
    allow_blocks = [b for b in evaluation.get("matched_decisions", []) if b == "allow"]
    # If the policy defines explicit allow blocks, absence of a match means deny
    # when the default is false.  A bare "allow = not deny" flips the decision
    # to allow whenever no deny/warn rule matched.
    if allow_blocks:
        return "allow", by_decision.get("allow", ["Policy allowed"]), {}
    if evaluation.get("allow_not_deny"):
        return "allow", ["Policy allowed (no deny rule matched)"], {}
    if defaults.get("allow"):
        return "allow", ["Policy allowed by default"], {}
    # Rego set/boolean rules such as deny-only policies have no "allow"
    # rule; an empty deny set means the request is not denied.  Only an
    # explicit "default allow = false" makes absence of an allow rule a deny.
    if "allow" not in evaluation.get("explicit_defaults", []):
        return "allow", ["Policy allowed (no deny/warn rule matched)"], {}
    return "deny", ["Policy denied (no allow rule matched; default allow = false)"], {}
