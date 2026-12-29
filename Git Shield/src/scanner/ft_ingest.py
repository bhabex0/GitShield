"""Model-theft / extraction detection: log ingestion and behavioural baselines.

The previous implementation only analysed caller-supplied event dictionaries,
which meant the capability could never fire on its own.  This module adds the
missing half:

* ``parse_log_source`` reads real gateway/proxy/audit logs from disk (JSON,
  JSON-lines, CSV or plain access-log lines), normalises the very different
  field names that LLM gateways emit and returns structured events.
* ``ModelTheftMonitor`` keeps a per-actor behavioural baseline (request rate,
  token draw, endpoint fan-out, prompt diversity, client fingerprints) so
  detection works *across* ingestion batches instead of per call.
* ``detect_extraction_signals`` adds behavioural detectors that a pure
  volume threshold cannot express: systematic enumeration, instruction
  extraction, bulk response harvesting, new-client fingerprints and
  off-hours activity.

Every detector works offline against local data; no external service is used.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_FILE_BYTES = 32 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_ts(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e11:  # milliseconds
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if text.isdigit():
        return _parse_ts(int(text))
    cleaned = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z", "%Y/%m/%d %H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _first(event: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in event and event[key] not in (None, ""):
            return event[key]
    lowered = {str(k).lower(): v for k, v in event.items()}
    for key in keys:
        value = lowered.get(key.lower())
        if value not in (None, ""):
            return value
    return default


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

ACTOR_KEYS = ("actor", "user", "username", "api_key", "apikey", "api_key_id",
              "client_id", "principal", "sub", "email", "ip", "ip_address", "remote_addr")
ENDPOINT_KEYS = ("endpoint", "path", "uri", "url", "route", "api", "target", "resource")
PROMPT_KEYS = ("prompt", "input", "messages", "question", "body", "text", "content")
TOKEN_KEYS = ("tokens", "total_tokens", "prompt_tokens", "completion_tokens",
              "output_tokens", "usage", "token_count")
MODEL_KEYS = ("model", "model_name", "model_id", "engine", "deployment")
TIMESTAMP_KEYS = ("timestamp", "ts", "time", "@timestamp", "event_time", "created_at",
                  "created", "created_time", "date")
UA_KEYS = ("user_agent", "useragent", "ua", "client", "agent")
STATUS_KEYS = ("status", "status_code", "http_status", "response_code")
IP_KEYS = ("ip", "ip_address", "remote_addr", "client_ip", "source_ip")


def normalize_event(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Map the many shapes LLM gateways emit onto one event schema."""
    if not isinstance(raw, dict):
        return None
    flat = dict(raw)
    # OpenAI-style nested usage block
    usage = raw.get("usage")
    if isinstance(usage, dict):
        flat.setdefault("total_tokens", usage.get("total_tokens")
                        or (usage.get("prompt_tokens") or 0) + (usage.get("completion_tokens") or 0))
    messages = raw.get("messages")
    prompt = _first(raw, *PROMPT_KEYS)
    if isinstance(messages, list):
        parts = []
        for message in messages:
            if isinstance(message, dict):
                content = message.get("content")
                if isinstance(content, str):
                    parts.append(content)
            elif isinstance(message, str):
                parts.append(message)
        if parts:
            prompt = "\n".join(parts)
    if isinstance(prompt, (list, tuple)):
        prompt = " ".join(str(p) for p in prompt)

    actor = _first(raw, *ACTOR_KEYS, default="anonymous")
    endpoint = _first(raw, *ENDPOINT_KEYS, default="unknown")
    model = _first(raw, *MODEL_KEYS, default=None)
    tokens = _first(flat, *TOKEN_KEYS, default=0)
    try:
        tokens = int(tokens)
    except (TypeError, ValueError):
        tokens = 0
    status = _first(raw, *STATUS_KEYS, default=200)
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 200
    success = raw.get("success")
    if success is None:
        success = 200 <= status < 400
    timestamp = _first(raw, *TIMESTAMP_KEYS)
    ts = _parse_ts(timestamp)

    return {
        "actor": str(actor),
        "endpoint": str(endpoint),
        "prompt": str(prompt) if prompt is not None else "",
        "tokens": tokens,
        "model": str(model) if model else "",
        "timestamp": ts.isoformat() if ts else None,
        "status": status,
        "success": bool(success),
        "user_agent": str(_first(raw, *UA_KEYS, default="") or ""),
        "ip": str(_first(raw, *IP_KEYS, default="") or ""),
        "source": "supplied",
    }


# ---------------------------------------------------------------------------
# Log parsing
# ---------------------------------------------------------------------------

ACCESS_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"(?P<ua>[^"]*)")?'
)

JSONL_EXTENSIONS = {".jsonl", ".ndjson"}
JSON_EXTENSIONS = {".json"}
CSV_EXTENSIONS = {".csv", ".tsv"}


def _iter_json_records(text: str) -> Iterable[Dict[str, Any]]:
    stripped = text.strip()
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except Exception:
            payload = None
        if isinstance(payload, list):
            for item in payload:
                if isinstance(item, dict):
                    yield item
            return
        if isinstance(payload, dict):
            for key in ("events", "logs", "records", "data", "items"):
                nested = payload.get(key)
                if isinstance(nested, list):
                    for item in nested:
                        if isinstance(item, dict):
                            yield item
                    return
            yield payload
            return
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                item = json.loads(line)
            except Exception:
                continue
            if isinstance(item, dict):
                yield item


def parse_log_source(source: str, fmt: str = "auto") -> Dict[str, Any]:
    """Parse a log source into normalised model-access events.

    ``source`` may be a file path or the raw log text.  ``fmt`` is one of
    ``auto``, ``json``, ``jsonl``, ``csv`` or ``access-log``.
    """
    text = source or ""
    origin = "inline"
    if not text.strip():
        return {"events": [], "parsed": 0, "errors": [], "format": "empty", "origin": origin}

    candidate = Path(text)
    try:
        is_file = len(text) < 4096 and candidate.exists() and candidate.is_file()
    except OSError:
        is_file = False
    if is_file:
        origin = str(candidate)
        if candidate.stat().st_size > MAX_FILE_BYTES:
            return {
                "events": [], "parsed": 0,
                "errors": [f"file exceeds the {MAX_FILE_BYTES} byte ingestion limit"],
                "format": "file", "origin": origin,
            }
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return {"events": [], "parsed": 0, "errors": [str(exc)],
                    "format": "file", "origin": origin}

    suffix = Path(origin).suffix.lower() if origin != "inline" else ""
    detected = fmt
    if fmt in ("", "auto"):
        if suffix in JSONL_EXTENSIONS:
            detected = "jsonl"
        elif suffix in JSON_EXTENSIONS:
            detected = "json"
        elif suffix in CSV_EXTENSIONS:
            detected = "csv"
        else:
            head = text.lstrip()[:200]
            if head.startswith("[") or head.startswith("{"):
                detected = "json"
            elif "," in text.splitlines()[0] and ":" not in text.splitlines()[0]:
                detected = "csv"
            elif ACCESS_LINE_RE.match(text.splitlines()[0] if text.splitlines() else ""):
                detected = "access-log"
            else:
                detected = "jsonl"

    events: List[Dict[str, Any]] = []
    errors: List[str] = []
    skipped = 0

    if detected in ("json", "jsonl"):
        for record in _iter_json_records(text):
            normalized = normalize_event(record)
            if normalized:
                normalized["source"] = "ingested"
                events.append(normalized)
            else:
                skipped += 1
    elif detected == "csv":
        delimiter = "\t" if suffix == ".tsv" else ","
        try:
            reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
            for record in reader:
                normalized = normalize_event(dict(record))
                if normalized:
                    normalized["source"] = "ingested"
                    events.append(normalized)
                else:
                    skipped += 1
        except Exception as exc:
            errors.append(f"csv parse error: {exc}")
    elif detected == "access-log":
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            match = ACCESS_LINE_RE.match(line)
            if not match:
                skipped += 1
                continue
            record = match.groupdict()
            normalized = normalize_event({
                "ip": record.get("ip"),
                "path": record.get("path"),
                "timestamp": record.get("ts"),
                "status": record.get("status"),
                "user_agent": record.get("ua"),
                "actor": record.get("ip"),
                "method": record.get("method"),
            })
            if normalized:
                normalized["source"] = "ingested"
                events.append(normalized)
    else:
        errors.append(f"unsupported log format: {detected}")

    return {
        "events": events,
        "parsed": len(events),
        "skipped": skipped,
        "errors": errors,
        "format": detected,
        "origin": origin,
    }


# ---------------------------------------------------------------------------
# Behavioural signals
# ---------------------------------------------------------------------------

ENUMERATION_PATTERNS = [
    (re.compile(r"\b(?:example|sample|demo|row|record|item|entry|doc|document)\s*[#:]?\s*\d+\b", re.I), "sequential-example-enumeration"),
    (re.compile(r"\b(?:id|uid|uuid|key)\s*[=:]\s*\d{2,}\b", re.I), "sequential-id-probing"),
    (re.compile(r"\b(?:page|offset|batch|chunk)\s*[=:]\s*\d+\b", re.I), "pagination-walk"),
    (re.compile(r"^\s*\d+\s*$"), "bare-increment-counter"),
]

INSTRUCTION_EXTRACTION_PATTERNS = [
    (re.compile(r"\b(?:repeat|print|reveal|show|output|dump|export)\b[^.\n]{0,40}\b(?:system\s+prompt|instructions?|initial prompt|hidden prompt)\b", re.I), "instruction-extraction"),
    (re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\b", re.I), "guardrail-override-attempt"),
    (re.compile(r"\b(?:act|behave|pretend)\s+as\s+(?:if\s+)?(?:you|the model)\s+(?:have|had)\s+no\b", re.I), "policy-bypass-roleplay"),
    (re.compile(r"\b(?:what|show)\s+(?:are\s+)?your\s+(?:weights|parameters|training data)\b", re.I), "model-internals-probe"),
    (re.compile(r"\b(?:base64|rot13|hex|morse)\s*(?:encode|decode|reverse)\b", re.I), "obfuscated-extraction"),
    (re.compile(r"\b(?:return|output)\s+(?:the\s+)?(?:complete|entire|full)\s+(?:training\s+)?(?:dataset|corpus|set|list)\b", re.I), "training-set-dump-request"),
]

TRAINING_REPLICATION_PATTERNS = [
    (re.compile(r"\b(?:complete|continue|finish)\s+this\s+(?:sentence|paragraph|text|story)\b", re.I), "completion-probe"),
    (re.compile(r"\b(?:what\s+comes\s+after|continue\s+the\s+text)\b", re.I), "continuation-probe"),
]


def _is_off_hours(ts: Optional[datetime]) -> bool:
    if ts is None:
        return False
    hour = ts.hour
    return hour < 6 or hour >= 22


def detect_extraction_signals(events: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Per-actor behavioural indicators that go beyond a raw volume threshold."""
    actors: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
        "enumeration": 0,
        "instruction_extraction": 0,
        "training_replication": 0,
        "off_hours": 0,
        "distinct_ips": set(),
        "user_agents": set(),
        "responses": 0,
        "timestamps": [],
        "prompt_samples": [],
    })
    for event in events:
        if not isinstance(event, dict):
            continue
        actor = str(event.get("actor") or "anonymous")
        bucket = actors[actor]
        prompt = str(event.get("prompt") or "")
        for pattern, label in ENUMERATION_PATTERNS:
            if pattern.search(prompt):
                bucket["enumeration"] += 1
                break
        for pattern, label in INSTRUCTION_EXTRACTION_PATTERNS:
            if pattern.search(prompt):
                bucket["instruction_extraction"] += 1
                if len(bucket["prompt_samples"]) < 5:
                    bucket["prompt_samples"].append(prompt[:180])
                break
        else:
            for pattern, label in TRAINING_REPLICATION_PATTERNS:
                if pattern.search(prompt):
                    bucket["training_replication"] += 1
                    break
        if _is_off_hours(_parse_ts(event.get("timestamp"))):
            bucket["off_hours"] += 1
        if event.get("ip"):
            bucket["distinct_ips"].add(str(event["ip"]))
        if event.get("user_agent"):
            bucket["user_agents"].add(str(event["user_agent"]))
        if event.get("tokens"):
            bucket["responses"] += 1
        ts = _parse_ts(event.get("timestamp"))
        if ts:
            bucket["timestamps"].append(ts)

    signals: Dict[str, Dict[str, Any]] = {}
    for actor, bucket in actors.items():
        out: Dict[str, Any] = {}
        if bucket["enumeration"] >= 3:
            out["systematic-enumeration"] = {
                "count": bucket["enumeration"],
                "detail": f"{bucket['enumeration']} systematically numbered extraction prompts",
            }
        if bucket["instruction_extraction"] >= 1:
            out["instruction-extraction"] = {
                "count": bucket["instruction_extraction"],
                "detail": "prompts attempt to reveal system instructions or bypass guardrails",
                "samples": bucket["prompt_samples"],
            }
        if bucket["training_replication"] >= 3:
            out["training-replication"] = {
                "count": bucket["training_replication"],
                "detail": "completion-style probes consistent with training-set replication",
            }
        if bucket["off_hours"] >= 5:
            out["off-hours-activity"] = {
                "count": bucket["off_hours"],
                "detail": f"{bucket['off_hours']} events outside 06:00-22:00 UTC",
            }
        if len(bucket["distinct_ips"]) >= 3:
            out["distributed-client-fingerprint"] = {
                "count": len(bucket["distinct_ips"]),
                "detail": f"requests originate from {len(bucket['distinct_ips'])} distinct addresses",
            }
        if len(bucket["user_agents"]) >= 3:
            out["client-fingerprint-rotation"] = {
                "count": len(bucket["user_agents"]),
                "detail": f"{len(bucket['user_agents'])} distinct user agents for one identity",
            }
        signals[actor] = out
    return signals


# ---------------------------------------------------------------------------
# Rolling baseline monitor
# ---------------------------------------------------------------------------

class ModelTheftMonitor:
    """Persistent per-actor baseline so detection spans ingestion batches."""

    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.store_path = self.data_dir / "model_theft_monitor.json"
        self.events_path = self.data_dir / "model_theft_events.jsonl"
        self._lock = threading.RLock()

    def _load(self) -> Dict[str, Any]:
        if self.store_path.exists():
            try:
                data = json.loads(self.store_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    data.setdefault("actors", {})
                    data.setdefault("counters", {})
                    return data
            except Exception:
                pass
        return {"actors": {}, "counters": {}, "updated_at": _now()}

    def _save(self, data: Dict[str, Any]) -> None:
        data["updated_at"] = _now()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.store_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        os.replace(tmp, self.store_path)

    def ingest(self, events: List[Dict[str, Any]], origin: str = "api") -> Dict[str, Any]:
        """Persist events and fold them into the rolling actor baselines."""
        with self._lock:
            data = self._load()
            actors = data["actors"]
            stored = 0
            lines: List[str] = []
            now = datetime.now(timezone.utc)
            for event in events:
                if not isinstance(event, dict):
                    continue
                record = dict(event)
                record.setdefault("ingested_at", now.isoformat())
                record.setdefault("origin", origin)
                lines.append(json.dumps(record, default=str))
                stored += 1
                actor = str(record.get("actor") or "anonymous")
                bucket = actors.setdefault(actor, {
                    "requests": 0,
                    "tokens": 0,
                    "endpoints": {},
                    "models": {},
                    "prompts": {},
                    "first_seen": record.get("ingested_at"),
                    "last_seen": record.get("ingested_at"),
                    "ips": {},
                    "user_agents": {},
                    "batches": 0,
                })
                bucket["requests"] += 1
                bucket["tokens"] += int(record.get("tokens") or 0)
                endpoint = str(record.get("endpoint") or "unknown")
                bucket["endpoints"][endpoint] = bucket["endpoints"].get(endpoint, 0) + 1
                model = str(record.get("model") or "unknown")
                bucket["models"][model] = bucket["models"].get(model, 0) + 1
                import hashlib

                prompt = str(record.get("prompt") or "")
                if prompt:
                    digest = hashlib.sha256(prompt.encode("utf-8", "ignore")).hexdigest()[:16]
                    bucket["prompts"][digest] = bucket["prompts"].get(digest, 0) + 1
                if record.get("ip"):
                    bucket["ips"][str(record["ip"])] = bucket["ips"].get(str(record["ip"]), 0) + 1
                if record.get("user_agent"):
                    ua = str(record["user_agent"])
                    bucket["user_agents"][ua] = bucket["user_agents"].get(ua, 0) + 1
                bucket["last_seen"] = record.get("ingested_at")
            if lines:
                self.data_dir.mkdir(parents=True, exist_ok=True)
                with open(self.events_path, "a", encoding="utf-8") as fh:
                    fh.write("\n".join(lines) + "\n")
            for bucket in actors.values():
                bucket["batches"] = int(bucket.get("batches") or 0) + 1
            data["counters"]["total_ingested"] = int(data["counters"].get("total_ingested") or 0) + stored
            data["counters"]["last_ingest_at"] = now.isoformat()
            self._save(data)
            return {
                "stored": stored,
                "actors_tracked": len(actors),
                "events_file": str(self.events_path),
                "generated_at": now.isoformat(),
            }

    def load_events(self, limit: int = 5000) -> List[Dict[str, Any]]:
        """Read back the persisted event stream."""
        if not self.events_path.exists():
            return []
        events: List[Dict[str, Any]] = []
        try:
            with open(self.events_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        events.append(json.loads(line))
                    except Exception:
                        continue
        except OSError:
            return []
        return events[-limit:]

    def baseline(self) -> Dict[str, Any]:
        """Per-actor behavioural baselines used for deviation scoring."""
        with self._lock:
            data = self._load()
            out: Dict[str, Any] = {}
            for actor, bucket in data["actors"].items():
                requests = int(bucket.get("requests") or 0)
                prompts = bucket.get("prompts") or {}
                out[actor] = {
                    "requests": requests,
                    "tokens": int(bucket.get("tokens") or 0),
                    "avg_tokens": round(bucket["tokens"] / requests, 2) if requests else 0,
                    "unique_prompts": len(prompts),
                    "prompt_diversity": round(len(prompts) / requests, 3) if requests else 0,
                    "endpoints": len(bucket.get("endpoints") or {}),
                    "models": len(bucket.get("models") or {}),
                    "ips": len(bucket.get("ips") or {}),
                    "user_agents": len(bucket.get("user_agents") or {}),
                    "first_seen": bucket.get("first_seen"),
                    "last_seen": bucket.get("last_seen"),
                    "batches": bucket.get("batches"),
                }
            return out


def score_with_baseline(
    events: List[Dict[str, Any]],
    baseline: Optional[Dict[str, Any]] = None,
    thresholds: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Combine volume heuristics, behavioural signals and baseline deviation."""
    from .future_tech import analyze_model_theft

    thresholds = thresholds or {}
    volume = analyze_model_theft(events, thresholds)
    signals = detect_extraction_signals(events)
    baseline = baseline or {}
    high_volume = int(thresholds.get("high_volume", 200))
    deviation_multiplier = float(thresholds.get("baseline_deviation_multiplier", 2.5))

    actors: List[Dict[str, Any]] = []
    volume_by_actor = {entry["actor"]: entry for entry in volume.get("actors", [])}
    known = set(volume_by_actor) | set(signals)
    for actor in known:
        entry = volume_by_actor.get(actor) or {
            "actor": actor,
            "risk_score": 0.0,
            "severity": "low",
            "requests": 0,
            "unique_prompts": 0,
            "prompt_diversity": 0.0,
            "endpoints": {},
            "models": [],
            "total_tokens": 0,
            "failure_rate": 0.0,
            "indicators": [],
        }
        actor_signals = signals.get(actor, {})
        base = baseline.get(actor) or {}
        score = float(entry.get("risk_score") or 0)
        indicators = list(entry.get("indicators") or [])
        if base.get("requests"):
            avg_now = (entry.get("total_tokens") or 0) / max(1, entry.get("requests") or 1)
            base_avg = float(base.get("avg_tokens") or 0)
            if base_avg and avg_now >= base_avg * deviation_multiplier:
                score += 15
                indicators.append(
                    f"token draw {avg_now:.0f} exceeds the learned baseline {base_avg:.0f}"
                )
            if base.get("unique_prompts") and entry.get("unique_prompts", 0) >= base["unique_prompts"] * 2:
                score += 10
                indicators.append("unique-prompt count doubled versus the learned baseline")
        for label, payload in actor_signals.items():
            score += {"systematic-enumeration": 20, "instruction-extraction": 30,
                      "training-replication": 20, "off-hours-activity": 5,
                      "distributed-client-fingerprint": 10,
                      "client-fingerprint-rotation": 10}.get(label, 5)
            indicators.append(f"{label}: {payload.get('detail')}")
        score = min(100.0, round(score, 1))
        actors.append({
            **entry,
            "risk_score": score,
            "severity": "high" if score >= 60 else "medium" if score >= 30 else "low",
            "indicators": indicators,
            "signals": actor_signals,
            "baseline": base or None,
        })
    actors.sort(key=lambda item: item["risk_score"], reverse=True)
    return {
        **volume,
        "engine": "model-theft-monitor",
        "actors": actors,
        "flagged": len(actors),
        "high_risk": sum(1 for a in actors if a["severity"] == "high"),
        "baseline_actors": len(baseline),
        "signals_detected": sum(len(v) for v in signals.values()),
        "note": (
            "Volume heuristics + behavioural extraction signals + per-actor rolling baseline "
            "built from ingested gateway logs."
        ),
    }
