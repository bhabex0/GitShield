"""API routes for the 2025-2026 future-tech security capabilities.

Registered from ``src.dashboard.app`` right after the enterprise extension.
All modules are local/heuristic; capability notes in each response state
honestly what is implemented vs. assessment-only.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, HTTPException, Query

from .auth import require_admin, require_analyst, require_viewer
# Filesystem confinement for caller-supplied roots/paths (2026-12-26 audit
# items H12/H13/H15) - fail closed instead of walking arbitrary server dirs.
from ..scanner.path_guard import PathGuardError, confine_path, scan_root
from .enterprise_ext import _audit, _graph_snapshot, _state
from ..scanner import future_tech as ft
from ..scanner import ft_dlp, ft_ingest, ft_llm, ft_pqc, ft_tee, ft_vault

FUTURE_FEATURES = [
    {
        "name": "Shadow data detection",
        "status": "implemented",
        "dashboard": True,
        "evidence": ["src/scanner/future_tech.py:scan_shadow_data", "/api/futuretech/shadow-data/scan", "/api/futuretech/shadow-data"],
        "controls": ["unmanaged asset detection", "forgotten backups", "prod data in test envs", "owner/encryption checks"],
        "notes": "Analyzes supplied inventory records; results persisted for viewer review.",
    },
    {
        "name": "Model theft / extraction detection",
        "status": "implemented",
        "dashboard": True,
        "evidence": [
            "src/scanner/future_tech.py:analyze_model_theft",
            "src/scanner/ft_ingest.py:parse_log_source",
            "src/scanner/ft_ingest.py:ModelTheftMonitor",
            "src/scanner/ft_ingest.py:detect_extraction_signals",
            "/api/futuretech/model-theft/ingest",
            "/api/futuretech/model-theft/analyze",
        ],
        "controls": [
            "gateway/proxy log ingestion (JSON, JSONL, CSV, access-log)",
            "per-actor rolling behavioural baseline",
            "systematic enumeration + instruction-extraction signals",
            "training-replication probes, client-fingerprint rotation, off-hours activity",
        ],
        "notes": "Ingests real gateway logs from disk, keeps a persistent per-actor baseline and scores "
                 "volume, behavioural extraction signals and baseline deviation.",
    },
    {
        "name": "Insider risk scoring",
        "status": "implemented",
        "dashboard": True,
        "evidence": ["src/scanner/future_tech.py:score_insider_risk", "/api/futuretech/insider-risk/score"],
        "controls": ["weighted factor model", "access + behaviour + HR lifecycle", "recommendations"],
        "notes": "Combines supplied access, egress, UEBA, privilege and lifecycle signals into a 0-100 score.",
    },
    {
        "name": "Data egress / DLP monitoring",
        "status": "implemented",
        "dashboard": True,
        "evidence": [
            "src/scanner/future_tech.py:scan_egress",
            "src/scanner/ft_dlp.py:classify_content",
            "src/scanner/ft_dlp.py:enforce",
            "src/scanner/ft_dlp.py:scan_tree",
            "src/scanner/ft_dlp.py:DlpStore",
            "/api/futuretech/dlp/enforce",
            "/api/futuretech/dlp/scan-tree",
            "/api/futuretech/dlp/policies",
        ],
        "controls": [
            "PII/PHI/PCI/secret regex + high-entropy credential detection",
            "admin-managed policies with per-category/channel/destination actions",
            "block / quarantine / redact / review enforcement with reason codes",
            "real directory-tree scanning and a durable alert + quarantine ledger",
        ],
        "notes": "Policy-driven DLP engine: classifies content, enforces a policy, quarantines blocked "
                 "payloads in redacted form and tracks the alert lifecycle.",
    },
    {
        "name": "Zero-trust ABAC evaluation",
        "status": "implemented",
        "dashboard": True,
        "evidence": ["src/scanner/future_tech.py:evaluate_abac", "/api/futuretech/abac/evaluate", "/api/futuretech/abac/policies"],
        "controls": ["deny overrides", "default deny", "attribute conditions", "obligations"],
        "notes": "Local ABAC policy evaluator; default zero-trust policy included and custom policies are admin-managed.",
    },
    {
        "name": "Quantum-ready crypto assessment",
        "status": "implemented",
        "dashboard": True,
        "evidence": [
            "src/scanner/future_tech.py:scan_quantum_readiness",
            "src/scanner/ft_pqc.py:assess_quantum_readiness",
            "src/scanner/ft_pqc.py:migration_plan",
            "/api/futuretech/quantum/scan",
        ],
        "controls": [
            "codebase-wide crypto inventory (RSA/ECC/DH/AES/3DES/MD5/SHA-1/TLS)",
            "NIST FIPS 203/204/205 replacement mapping per primitive",
            "harvest-now-decrypt-later exposure scoring from data lifetime",
            "crypto-agility analysis (key ids, provider indirection, rotation)",
        ],
        "notes": "Full assessment over the real code base with a prioritised post-quantum migration "
                 "plan. Live traffic still uses classical cryptography until the plan is applied.",
    },
    {
        "name": "Confidential computing posture",
        "status": "implemented",
        "dashboard": True,
        "evidence": [
            "src/scanner/future_tech.py:assess_confidential_computing",
            "src/scanner/ft_tee.py:assess_posture",
            "src/scanner/ft_tee.py:validate_attestation_evidence",
            "/api/futuretech/confidential/assess",
        ],
        "controls": [
            "10 control checks (TEE runtime, attestation, measurement binding, debug flags, signing, isolation)",
            "real infrastructure scanning (Docker/K8s/Helm/Terraform/systemd/CI)",
            "attestation quote/report structural validation with measurement matching",
            "posture score, grade and prioritised hardening plan",
        ],
        "notes": "Control-based posture assessment over real infrastructure files, with optional "
                 "verification of a supplied attestation report.",
    },
    {
        "name": "Data mesh governance validation",
        "status": "implemented",
        "dashboard": True,
        "evidence": ["src/scanner/future_tech.py:validate_data_mesh", "/api/futuretech/data-mesh/validate"],
        "controls": ["domain/product ownership", "classification checks", "grant least privilege", "cross-domain contracts"],
        "notes": "Validates supplied domain/access configuration against governance rules.",
    },
    {
        "name": "LLM-assisted security code review",
        "status": "implemented",
        "dashboard": True,
        "evidence": [
            "src/scanner/future_tech.py:review_code_diff",
            "src/scanner/ft_llm.py:review_with_llm",
            "src/scanner/ft_llm.py:parse_llm_review",
            "/api/futuretech/code-review",
            "/api/futuretech/llm/status",
        ],
        "controls": [
            "local LLM provider (Ollama / OpenAI-compatible) auto-discovery",
            "structured prompt with diff, file context and deterministic findings",
            "strict JSON validation of model output (invalid output is discarded)",
            "deterministic rule engine always runs as the floor",
        ],
        "notes": "Runs the deterministic rule engine and augments it with a local LLM review when a "
                 "model endpoint is reachable; the response states which engine produced the result.",
    },
    {
        "name": "Secrets lifecycle automation",
        "status": "implemented",
        "dashboard": True,
        "evidence": [
            "src/scanner/future_tech.py:plan_secret_rotation",
            "src/scanner/ft_vault.py:LocalVault",
            "src/scanner/ft_vault.py:execute_rotation",
            "src/scanner/ft_vault.py:rotate_with_provider",
            "/api/futuretech/vault/secrets",
            "/api/futuretech/secrets-lifecycle/rotate",
        ],
        "controls": [
            "AES-256-GCM encrypted vault with version history",
            "executed rotation: new value, target-file rewrite, old version revoked, audit ledger",
            "provider adapters for HashiCorp Vault / AWS / GCP / Azure with honest status",
            "overdue/due-soon planning from the live vault inventory",
        ],
        "notes": "Rotation is really executed against the encrypted local vault (or a configured "
                 "provider); every step is written to an audit ledger.",
    },
    {
        "name": "Multi-cloud data flow mapping",
        "status": "implemented",
        "dashboard": True,
        "evidence": ["src/scanner/future_tech.py:map_multicloud_flows", "/api/futuretech/multicloud/flow"],
        "controls": ["provider inference", "cross-provider detection", "public/unencrypted risk flags"],
        "notes": "Maps data flows from the local graph snapshot or caller-supplied nodes/edges; does not query cloud APIs.",
    },
]


def register_future_tech_ext(app, get_db_connection, data_dir=None) -> None:
    data_dir = Path(data_dir or os.getenv("GITSHIELD_DATA_DIR") or "data")
    store_path = data_dir / "future_tech_state.json"
    lock = threading.RLock()
    memory: Dict[str, Any] = {}

    # live engines - stateful stores backed by the data directory
    dlp_store = ft_dlp.DlpStore(data_dir)
    theft_monitor = ft_ingest.ModelTheftMonitor(data_dir)
    vault = ft_vault.LocalVault(data_dir)
    project_root = Path(__file__).resolve().parents[2]

    def _default_policy(policy_id: Optional[str] = None) -> Dict[str, Any]:
        if policy_id:
            found = dlp_store.policy(policy_id)
            if found:
                return found
        return ft_dlp.DEFAULT_DLP_POLICY

    def _load() -> Dict[str, Any]:
        with lock:
            if memory.get("loaded"):
                return memory["data"]
            data: Dict[str, Any] = {"results": {}, "egress_alerts": [], "policies": []}
            try:
                if store_path.exists():
                    raw = json.loads(store_path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        data["results"] = raw.get("results") or {}
                        data["egress_alerts"] = raw.get("egress_alerts") or []
                        data["policies"] = raw.get("policies") or []
            except Exception:
                pass
            memory["loaded"] = True
            memory["data"] = data
            return data

    def _save() -> None:
        with lock:
            try:
                store_path.parent.mkdir(parents=True, exist_ok=True)
                store_path.write_text(json.dumps(memory["data"], indent=2, default=str), encoding="utf-8")
            except Exception:
                pass

    def _store_result(key: str, result: Dict[str, Any]) -> Dict[str, Any]:
        data = _load()
        data["results"][key] = result
        _save()
        return result

    def _latest(key: str) -> Dict[str, Any]:
        return _load()["results"].get(key) or {}

    def _audited(actor: str, event_type: str, entity_id: str, details: Dict[str, Any]) -> None:
        try:
            conn = get_db_connection()
            try:
                _audit(conn, actor, event_type, "future_tech", entity_id, details)
            finally:
                conn.close()
        except Exception:
            pass

    def _actor(current_user: dict) -> str:
        return str((current_user or {}).get("id") or (current_user or {}).get("username") or "unknown")

    # ---------------- status ----------------
    @app.get("/api/futuretech/status")
    async def futuretech_status(current_user: dict = Depends(require_viewer)):
        capabilities = ft.get_future_tech_capabilities()
        results = _load()["results"]
        alerts = _load()["egress_alerts"]
        summaries = {
            "shadow_data": _summary(results.get("shadow_data"), ["total", "risk_score"]),
            "model_theft": _summary(results.get("model_theft"), ["flagged", "high_risk", "analyzed_events", "baseline_actors"]),
            "insider_risk": _summary(results.get("insider_risk"), ["subjects_scored", "high_risk"]),
            "egress": {"alerts": len(alerts), "latest_verdict": (results.get("egress") or {}).get("verdict")},
            "dlp": {
                "alerts": len(dlp_store.alerts(200)),
                "policies": len(dlp_store.policies()),
                "quarantined": len(dlp_store.quarantine_records()),
                "tree_violations": (results.get("dlp_tree_scan") or {}).get("total", 0),
            },
            "quantum": _summary(results.get("quantum"), ["files_scanned", "total", "readiness_score", "readiness"]),
            "confidential": _summary(results.get("confidential"), ["status", "detected", "posture_score", "grade"]),
            "data_mesh": _summary(results.get("data_mesh"), ["domains", "products", "total", "governance_score"]),
            "code_review": _summary(results.get("code_review"), ["total_comments", "blocking", "verdict", "engine"]),
            "llm": (results.get("code_review") or {}).get("llm") or {"requested": True, "used": False},
            "secrets_lifecycle": _summary(results.get("secrets_lifecycle"), ["total", "overdue", "due_soon", "manual_required"]),
            "vault": {"secrets": len(vault.list()), "providers": len(ft_vault.detect_providers())},
            "abac_policies": len(_abac_policies()),
            "multicloud_risk_flows": (_latest("multicloud") or {}).get("risk_flows", 0),
        }
        return {
            "status": "ok",
            "capabilities": capabilities["capabilities"],
            "notes": capabilities["notes"],
            "summaries": summaries,
            "last_updated": {
                key: (value or {}).get("generated_at") for key, value in results.items()
            },
        }

    def _summary(result: Optional[Dict[str, Any]], keys: List[str]) -> Dict[str, Any]:
        result = result or {}
        out = {k: result.get(k) for k in keys if k in result}
        if result.get("generated_at"):
            out["generated_at"] = result.get("generated_at")
        return out

    # ---------------- shadow data ----------------
    @app.post("/api/futuretech/shadow-data/scan")
    async def shadow_data_scan(body: dict, current_user: dict = Depends(require_analyst)):
        records = body.get("records")
        if records is None:
            records = body.get("items") or []
        if not isinstance(records, list):
            raise HTTPException(status_code=400, detail="records must be a list")
        result = _store_result("shadow_data", ft.scan_shadow_data(records))
        _audited(_actor(current_user), "futuretech.shadow_data.scan", "shadow-data", {"scanned": result["scanned"], "findings": result["total"]})
        return result

    @app.get("/api/futuretech/shadow-data")
    async def shadow_data_latest(current_user: dict = Depends(require_viewer)):
        return _latest("shadow_data") or {"findings": [], "total": 0, "scanned": 0, "risk_score": 0, "note": "No shadow data scan has been run yet."}

    # ---------------- model theft ----------------
    @app.post("/api/futuretech/model-theft/ingest")
    async def model_theft_ingest(body: dict, current_user: dict = Depends(require_analyst)):
        """Ingest real gateway/proxy logs from disk or inline content."""
        source = body.get("path") or body.get("file") or body.get("content") or body.get("logs") or ""
        if not source:
            raise HTTPException(status_code=400, detail="path or content is required")
        fmt = str(body.get("format") or "auto")
        src = str(source)
        # H12: values arriving via path/file keys are filesystem paths -
        # confine them to the scan root (previously ANY existing file <4KB
        # was read wholesale from an analyst-supplied path).
        if body.get("path") or body.get("file"):
            try:
                src = str(confine_path(src, scan_root(), must_exist=True))
            except PathGuardError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        parsed = ft_ingest.parse_log_source(src, fmt)
        if parsed.get("errors") and not parsed.get("parsed"):
            raise HTTPException(status_code=400, detail=parsed["errors"][0])
        stored = theft_monitor.ingest(parsed["events"], origin=parsed.get("origin") or "api")
        _audited(_actor(current_user), "futuretech.model_theft.ingest", "model-theft",
                 {"parsed": parsed["parsed"], "stored": stored["stored"], "format": parsed["format"]})
        return {
            "status": "ok",
            "parsed": parsed["parsed"],
            "skipped": parsed.get("skipped", 0),
            "format": parsed["format"],
            "origin": parsed["origin"],
            "stored": stored["stored"],
            "actors_tracked": stored["actors_tracked"],
            "errors": parsed.get("errors", []),
            "generated_at": ft._now(),
        }

    @app.get("/api/futuretech/model-theft/events")
    async def model_theft_events(limit: int = Query(200, ge=1, le=5000),
                                 current_user: dict = Depends(require_viewer)):
        events = theft_monitor.load_events(limit)
        return {"items": events, "total": len(events)}

    @app.get("/api/futuretech/model-theft/baseline")
    async def model_theft_baseline(current_user: dict = Depends(require_viewer)):
        baseline = theft_monitor.baseline()
        return {"actors": baseline, "total": len(baseline)}

    @app.post("/api/futuretech/model-theft/analyze")
    async def model_theft_analyze(body: dict, current_user: dict = Depends(require_analyst)):
        events = body.get("events") or body.get("logs") or []
        if not isinstance(events, list):
            raise HTTPException(status_code=400, detail="events must be a list")
        supplied = [ft_ingest.normalize_event(e) for e in events if isinstance(e, dict)]
        supplied = [e for e in supplied if e]
        ingested = theft_monitor.load_events(2000)
        merged = ingested + supplied
        result = ft_ingest.score_with_baseline(
            merged, theft_monitor.baseline(), body.get("thresholds"))
        result["supplied_events"] = len(supplied)
        result["ingested_events"] = len(ingested)
        _store_result("model_theft", result)
        _audited(_actor(current_user), "futuretech.model_theft.analyze", "model-theft",
                 {"events": result["analyzed_events"], "flagged": result["flagged"]})
        return result

    @app.get("/api/futuretech/model-theft")
    async def model_theft_latest(current_user: dict = Depends(require_viewer)):
        latest = _latest("model_theft")
        if latest:
            return latest
        baseline = theft_monitor.baseline()
        return {
            "actors": [], "flagged": 0, "analyzed_events": len(theft_monitor.load_events(2000)),
            "baseline_actors": len(baseline),
            "note": "No model theft analysis has been run yet. Ingest gateway logs to build the baseline.",
        }

    # ---------------- insider risk ----------------
    @app.post("/api/futuretech/insider-risk/score")
    async def insider_risk_score(body: dict, current_user: dict = Depends(require_analyst)):
        subjects = body.get("subjects")
        if subjects is None and isinstance(body.get("user"), dict):
            subjects = [body]
        if not isinstance(subjects, list):
            raise HTTPException(status_code=400, detail="subjects must be a list")
        result = _store_result("insider_risk", ft.score_insider_risk(subjects))
        _audited(_actor(current_user), "futuretech.insider_risk.score", "insider-risk", {"subjects": result["subjects_scored"], "high_risk": result["high_risk"]})
        return result

    @app.get("/api/futuretech/insider-risk")
    async def insider_risk_latest(current_user: dict = Depends(require_viewer)):
        return _latest("insider_risk") or {"results": [], "subjects_scored": 0, "high_risk": 0, "note": "No insider risk scoring has been run yet."}

    # ---------------- egress DLP ----------------
    @app.post("/api/futuretech/egress/scan")
    async def egress_scan(body: dict, current_user: dict = Depends(require_analyst)):
        content = body.get("content")
        if content is None:
            raise HTTPException(status_code=400, detail="content is required")
        result = ft.scan_egress(
            str(body.get("channel") or "unknown"),
            str(content),
            destination=str(body.get("destination") or ""),
            actor=str(body.get("actor") or _actor(current_user)),
        )
        data = _load()
        data["results"]["egress"] = result
        record = dict(result)
        record["alert_id"] = "egress-" + uuid.uuid4().hex[:10]
        record["created_at"] = result["generated_at"]
        data["egress_alerts"] = ([record] + data["egress_alerts"])[:100]
        _save()
        _audited(_actor(current_user), "futuretech.egress.scan", record["alert_id"], {"verdict": result["verdict"], "risk_score": result["risk_score"]})
        return result

    @app.get("/api/futuretech/egress/alerts")
    async def egress_alerts(limit: int = Query(50, ge=1, le=200), current_user: dict = Depends(require_viewer)):
        data = _load()
        return {"items": data["egress_alerts"][:limit], "total": len(data["egress_alerts"]), "latest": data["results"].get("egress")}

    # ---------------- DLP policy engine ----------------
    @app.get("/api/futuretech/dlp/policies")
    async def dlp_policies(current_user: dict = Depends(require_viewer)):
        policies = dlp_store.policies()
        return {"policies": policies, "total": len(policies)}

    @app.post("/api/futuretech/dlp/policies")
    async def dlp_add_policy(body: dict, current_user: dict = Depends(require_admin)):
        policy_id = str(body.get("policy_id") or "").strip()
        if not policy_id:
            raise HTTPException(status_code=400, detail="policy_id is required")
        category_actions = body.get("category_actions") or ft_dlp.DEFAULT_DLP_POLICY["category_actions"]
        invalid = [a for a in category_actions.values() if a not in ft_dlp.CATEGORY_ACTIONS]
        if invalid:
            raise HTTPException(status_code=400, detail=f"invalid action(s): {invalid}")
        policy = {
            "policy_id": policy_id,
            "name": str(body.get("name") or policy_id),
            "description": str(body.get("description") or ""),
            "enabled": bool(body.get("enabled", True)),
            "default_action": str(body.get("default_action") or "review"),
            "category_actions": category_actions,
            "channel_overrides": body.get("channel_overrides") or {},
            "destination_overrides": body.get("destination_overrides") or {},
            "min_severity_for_action": body.get("min_severity_for_action")
                                      or ft_dlp.DEFAULT_DLP_POLICY["min_severity_for_action"],
            "created_at": ft._now(),
            "created_by": _actor(current_user),
        }
        dlp_store.add_policy(policy)
        _audited(_actor(current_user), "futuretech.dlp.policy.create", policy_id, {"name": policy["name"]})
        return {"status": "ok", "policy": policy}

    @app.delete("/api/futuretech/dlp/policies/{policy_id}")
    async def dlp_delete_policy(policy_id: str, current_user: dict = Depends(require_admin)):
        if policy_id == ft_dlp.DEFAULT_DLP_POLICY["policy_id"]:
            raise HTTPException(status_code=400, detail="The default DLP policy cannot be deleted")
        if not dlp_store.delete_policy(policy_id):
            raise HTTPException(status_code=404, detail="Policy not found")
        _audited(_actor(current_user), "futuretech.dlp.policy.delete", policy_id, {})
        return {"status": "ok", "policy_id": policy_id}

    @app.post("/api/futuretech/dlp/enforce")
    async def dlp_enforce(body: dict, current_user: dict = Depends(require_analyst)):
        """Apply the DLP policy to a payload and record the decision."""
        content = body.get("content")
        if content is None:
            raise HTTPException(status_code=400, detail="content is required")
        policy = _default_policy(body.get("policy_id"))
        decision = ft_dlp.enforce(
            str(content),
            channel=str(body.get("channel") or "unknown"),
            destination=str(body.get("destination") or ""),
            actor=str(body.get("actor") or _actor(current_user)),
            policy=policy,
        )
        alert = None
        if decision["verdict"] in ("block", "quarantine", "review"):
            alert = dlp_store.record_alert(decision, context={"source": "api"})
        _audited(_actor(current_user), "futuretech.dlp.enforce",
                 (alert or {}).get("alert_id") or "dlp-inline",
                 {"verdict": decision["verdict"], "action_source": decision["action_source"]})
        return {**decision, "alert": alert}

    @app.post("/api/futuretech/dlp/scan-tree")
    async def dlp_scan_tree(body: dict | None = None, current_user: dict = Depends(require_analyst)):
        """Scan a real directory tree for DLP policy violations."""
        body = body or {}
        raw_root = str(body.get("root") or project_root)
        # H15: confine the caller-supplied root to the scan root
        try:
            root = confine_path(raw_root, scan_root(), must_exist=True, must_be_dir=True)
        except PathGuardError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        policy = _default_policy(body.get("policy_id"))
        result = ft_dlp.scan_tree(root, policy=policy,
                                  extensions=body.get("extensions"))
        result["policy_id"] = policy.get("policy_id")
        for violation in result.get("violations", []):
            decision = ft_dlp.enforce("", channel="file", destination=violation["path"], policy=policy)
            dlp_store.record_alert(decision, context={"source": "tree-scan", "path": violation["path"]})
        _store_result("dlp_tree_scan", result)
        _audited(_actor(current_user), "futuretech.dlp.scan_tree", str(root),
                 {"scanned": result["scanned"], "violations": result["total"]})
        return result

    @app.get("/api/futuretech/dlp/alerts")
    async def dlp_alerts(limit: int = Query(50, ge=1, le=200),
                         status: Optional[str] = Query(None),
                         current_user: dict = Depends(require_viewer)):
        alerts = dlp_store.alerts(limit, status)
        return {"items": alerts, "total": len(alerts)}

    @app.post("/api/futuretech/dlp/alerts/{alert_id}/status")
    async def dlp_alert_status(alert_id: str, body: dict, current_user: dict = Depends(require_admin)):
        status = str(body.get("status") or "acknowledged")
        alert = dlp_store.set_alert_status(alert_id, status, actor=_actor(current_user))
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")
        _audited(_actor(current_user), "futuretech.dlp.alert.status", alert_id, {"status": status})
        return {"status": "ok", "alert": alert}

    @app.get("/api/futuretech/dlp/quarantine")
    async def dlp_quarantine(current_user: dict = Depends(require_admin)):
        records = dlp_store.quarantine_records()
        return {"items": records, "total": len(records),
                "note": "Quarantined payloads are stored redacted; release requires admin approval."}

    # ---------------- ABAC ----------------
    def _abac_policies() -> List[Dict[str, Any]]:
        return [ft.DEFAULT_ABAC_POLICY] + list(_load()["policies"])

    @app.get("/api/futuretech/abac/policies")
    async def abac_policies(current_user: dict = Depends(require_viewer)):
        policies = _abac_policies()
        return {"policies": policies, "total": len(policies)}

    @app.post("/api/futuretech/abac/policies")
    async def abac_add_policy(body: dict, current_user: dict = Depends(require_admin)):
        rules = body.get("rules")
        if not isinstance(rules, list):
            raise HTTPException(status_code=400, detail="rules must be a list")
        policy = {
            "policy_id": str(body.get("policy_id") or "abac-" + uuid.uuid4().hex[:8]),
            "name": str(body.get("name") or "Custom ABAC policy"),
            "description": str(body.get("description") or ""),
            "default_effect": str(body.get("default_effect") or "deny").lower(),
            "continuous_verification": bool(body.get("continuous_verification", True)),
            "rules": rules,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "created_by": _actor(current_user),
        }
        data = _load()
        data["policies"] = [p for p in data["policies"] if p.get("policy_id") != policy["policy_id"]]
        data["policies"].append(policy)
        _save()
        _audited(_actor(current_user), "futuretech.abac.policy.create", policy["policy_id"], {"name": policy["name"]})
        return {"status": "ok", "policy": policy}

    @app.delete("/api/futuretech/abac/policies/{policy_id}")
    async def abac_delete_policy(policy_id: str, current_user: dict = Depends(require_admin)):
        if policy_id == ft.DEFAULT_ABAC_POLICY["policy_id"]:
            raise HTTPException(status_code=400, detail="Default zero-trust policy cannot be deleted")
        data = _load()
        before = len(data["policies"])
        data["policies"] = [p for p in data["policies"] if p.get("policy_id") != policy_id]
        if len(data["policies"]) == before:
            raise HTTPException(status_code=404, detail="Policy not found")
        _save()
        _audited(_actor(current_user), "futuretech.abac.policy.delete", policy_id, {})
        return {"status": "ok", "policy_id": policy_id}

    @app.post("/api/futuretech/abac/evaluate")
    async def abac_evaluate(body: dict, current_user: dict = Depends(require_viewer)):
        policy = body.get("policy")
        policy_id = body.get("policy_id")
        if policy_id and not policy:
            policy = next((p for p in _abac_policies() if p.get("policy_id") == policy_id), None)
            if policy is None:
                raise HTTPException(status_code=404, detail="Policy not found")
        action = str(body.get("action") or "read")
        subject = body.get("subject") or {}
        resource = body.get("resource") or {}
        if not isinstance(subject, dict) or not isinstance(resource, dict):
            raise HTTPException(status_code=400, detail="subject and resource must be objects")
        return ft.evaluate_abac(policy, subject, resource, action, body.get("context") or {})

    # ---------------- quantum ----------------
    @app.post("/api/futuretech/quantum/scan")
    async def quantum_scan(body: dict | None = None, current_user: dict = Depends(require_analyst)):
        """Assess quantum readiness over supplied files or a real code base."""
        body = body or {}
        files = body.get("files")
        if files is None:
            # H15: confine the caller-supplied root to the scan root
            try:
                root = confine_path(str(body.get("root") or project_root),
                                    scan_root(), must_exist=True, must_be_dir=True)
            except PathGuardError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            files = ft_pqc.collect_source_files(root)
            if not files:
                raise HTTPException(status_code=400, detail=f"no readable source files under {root}")
        if not isinstance(files, list):
            raise HTTPException(status_code=400, detail="files must be a list of {path, content}")
        result = ft_pqc.assess_quantum_readiness(
            files, data_lifetime_years=int(body.get("data_lifetime_years") or 10))
        _store_result("quantum", result)
        _audited(_actor(current_user), "futuretech.quantum.scan", "quantum",
                 {"files": result["files_scanned"], "actions": result["migration_plan"]["total_actions"]})
        return result

    @app.get("/api/futuretech/quantum")
    async def quantum_latest(current_user: dict = Depends(require_viewer)):
        return _latest("quantum") or {"findings": [], "total": 0, "files_scanned": 0, "readiness": "unknown", "note": "No quantum readiness scan has been run yet."}

    # ---------------- confidential computing ----------------
    @app.post("/api/futuretech/confidential/assess")
    async def confidential_assess(body: dict | None = None, current_user: dict = Depends(require_analyst)):
        """Control-based confidential-computing posture assessment."""
        body = body or {}
        files = body.get("files")
        if files is None:
            # H15: confine the caller-supplied root to the scan root
            try:
                root = confine_path(str(body.get("root") or project_root),
                                    scan_root(), must_exist=True, must_be_dir=True)
            except PathGuardError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            files = ft_tee._read_infra_files(root)
            if not files:
                raise HTTPException(status_code=400, detail=f"no readable infrastructure files under {root}")
        if not isinstance(files, list):
            raise HTTPException(status_code=400, detail="files must be a list")
        result = ft_tee.assess_posture(
            files,
            body.get("environment") or {},
            expected_measurement=body.get("expected_measurement"),
            attestation_evidence=body.get("attestation_evidence"),
        )
        _store_result("confidential", result)
        _audited(_actor(current_user), "futuretech.confidential.assess", "confidential",
                 {"status": result["status"], "score": result["posture_score"]})
        return result

    @app.post("/api/futuretech/confidential/verify-attestation")
    async def confidential_verify_attestation(body: dict, current_user: dict = Depends(require_analyst)):
        evidence = body.get("evidence")
        if evidence is None:
            raise HTTPException(status_code=400, detail="evidence is required")
        result = ft_tee.validate_attestation_evidence(evidence)
        _audited(_actor(current_user), "futuretech.confidential.verify_attestation", "attestation",
                 {"status": result["status"]})
        return result

    @app.get("/api/futuretech/confidential")
    async def confidential_latest(current_user: dict = Depends(require_viewer)):
        return _latest("confidential") or {"status": "not-assessed", "detected": [], "evidence": {}, "gaps": [], "note": "No confidential computing assessment has been run yet."}

    # ---------------- data mesh ----------------
    @app.post("/api/futuretech/data-mesh/validate")
    async def data_mesh_validate(body: dict, current_user: dict = Depends(require_analyst)):
        config = body.get("config") if isinstance(body.get("config"), dict) else body
        result = _store_result("data_mesh", ft.validate_data_mesh(config))
        _audited(_actor(current_user), "futuretech.data_mesh.validate", "data-mesh", {"domains": result["domains"], "findings": result["total"]})
        return result

    @app.get("/api/futuretech/data-mesh")
    async def data_mesh_latest(current_user: dict = Depends(require_viewer)):
        return _latest("data_mesh") or {"findings": [], "total": 0, "domains": 0, "products": 0, "governance_score": 100, "note": "No data mesh validation has been run yet."}

    # ---------------- code review ----------------
    @app.post("/api/futuretech/code-review")
    async def code_review(body: dict, current_user: dict = Depends(require_analyst)):
        """Security code review - deterministic rules plus a local LLM review."""
        diff_text = body.get("diff")
        files = body.get("files") or []
        if diff_text is None and not files:
            raise HTTPException(status_code=400, detail="diff or files is required")
        use_llm = bool(body.get("use_llm", True))
        provider_config = body.get("provider") if isinstance(body.get("provider"), dict) else None
        result = ft_llm.review_with_llm(str(diff_text or ""), files,
                                        provider_config=provider_config, use_llm=use_llm)
        _store_result("code_review", result)
        _audited(_actor(current_user), "futuretech.code_review", "code-review",
                 {"comments": result["total_comments"], "verdict": result["verdict"],
                  "engine": result.get("engine")})
        return result

    @app.get("/api/futuretech/llm/status")
    async def llm_status(current_user: dict = Depends(require_viewer)):
        """Report whether a local LLM provider is reachable."""
        probe = ft_llm.probe_provider()
        return probe

    @app.get("/api/futuretech/code-review")
    async def code_review_latest(current_user: dict = Depends(require_viewer)):
        return _latest("code_review") or {"comments": [], "total_comments": 0, "verdict": "not-run", "note": "No code review has been run yet."}

    # ---------------- secrets lifecycle ----------------
    def _derive_credentials(limit: int = 200) -> List[Dict[str, Any]]:
        creds: List[Dict[str, Any]] = []
        try:
            conn = get_db_connection()
            try:
                cur = conn.cursor()
                cur.execute(
                    """SELECT case_id, credential_type, provider, owner, due_at, status, created_at
                       FROM rotation_cases ORDER BY created_at DESC LIMIT ?""",
                    (limit,),
                )
                for row in cur.fetchall():
                    creds.append({
                        "credential_id": row[0],
                        "name": f"{row[1] or 'credential'} ({row[0]})",
                        "credential_type": row[1] or "unknown",
                        "provider": row[2] or "unknown",
                        "owner": row[3] or None,
                        "expires_at": row[4],
                        "status": row[5],
                        "last_rotated": None,
                        "ttl_days": 90,
                        "auto_rotate_supported": False,
                        "vault_configured": False,
                    })
            finally:
                conn.close()
        except Exception:
            creds = []
        return creds

    @app.post("/api/futuretech/secrets-lifecycle/plan")
    async def secrets_lifecycle_plan(body: dict | None = None, current_user: dict = Depends(require_analyst)):
        body = body or {}
        credentials = body.get("credentials")
        if credentials is None:
            credentials = _derive_credentials()
            # the live vault inventory is authoritative when it holds secrets
            for entry in vault.list():
                rotation = entry.get("rotation") or {}
                credentials.append({
                    "credential_id": entry.get("secret_id"),
                    "name": entry.get("name"),
                    "credential_type": "secret",
                    "provider": entry.get("provider") or "local-vault",
                    "owner": entry.get("owner"),
                    "expires_at": None,
                    "status": "active",
                    "last_rotated": rotation.get("last_rotated") or entry.get("updated_at"),
                    "ttl_days": int(rotation.get("ttl_days") or ft_vault.DEFAULT_TTL_DAYS),
                    "auto_rotate_supported": True,
                    "vault_configured": True,
                })
        if not isinstance(credentials, list):
            raise HTTPException(status_code=400, detail="credentials must be a list")
        result = ft.plan_secret_rotation(credentials)
        result["vault_inventory"] = len(vault.list())
        _store_result("secrets_lifecycle", result)
        _audited(_actor(current_user), "futuretech.secrets_lifecycle.plan", "secrets-lifecycle", {"total": result["total"], "overdue": result["overdue"]})
        return result

    @app.get("/api/futuretech/secrets-lifecycle")
    async def secrets_lifecycle_latest(current_user: dict = Depends(require_viewer)):
        return _latest("secrets_lifecycle") or {"tasks": [], "total": 0, "overdue": 0, "due_soon": 0, "note": "No secrets lifecycle plan has been generated yet."}

    @app.post("/api/futuretech/secrets-lifecycle/rotate")
    async def secrets_lifecycle_rotate(body: dict, current_user: dict = Depends(require_admin)):
        """Execute a credential rotation against the vault or a configured provider."""
        credential_id = str(body.get("credential_id") or "").strip()
        if not credential_id:
            raise HTTPException(status_code=400, detail="credential_id is required")
        provider = str(body.get("provider") or "").strip()
        dry_run = bool(body.get("dry_run", False))
        targets = body.get("targets")

        if provider and provider.lower() not in ("local-vault", "local"):
            result = ft_vault.rotate_with_provider(provider, credential_id, actor=_actor(current_user))
            _audited(_actor(current_user), "futuretech.secrets_lifecycle.rotate", credential_id,
                     {"executed": result.get("executed", False), "provider": provider})
            return result

        try:
            result = ft_vault.execute_rotation(
                vault, credential_id, actor=_actor(current_user),
                targets=targets, dry_run=dry_run,
            )
        except ft_vault.VaultError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        _audited(_actor(current_user), "futuretech.secrets_lifecycle.rotate", credential_id,
                 {"executed": result.get("executed", False), "status": result.get("status")})
        return result

    # ---------------- encrypted vault ----------------
    @app.get("/api/futuretech/vault/secrets")
    async def vault_secrets(current_user: dict = Depends(require_admin)):
        """List vault metadata (values are never returned by this endpoint).

        Admin only: the inventory (names/providers/owners/rotation state) is
        itself sensitive (2026-12-26 audit).
        """
        return {"items": vault.list(), "total": len(vault.list()),
                "note": "Secret values are encrypted at rest and never returned by the list endpoint."}

    @app.get("/api/futuretech/vault/secrets/{secret_id}")
    async def vault_secret(secret_id: str, reveal: bool = Query(False),
                           current_user: dict = Depends(require_admin)):
        record = vault.get(secret_id, reveal=reveal)
        if not record:
            raise HTTPException(status_code=404, detail="Secret not found")
        return record

    @app.post("/api/futuretech/vault/secrets")
    async def vault_put_secret(body: dict, current_user: dict = Depends(require_admin)):
        secret_id = str(body.get("secret_id") or body.get("name") or "").strip()
        value = body.get("value")
        if not secret_id or value is None:
            raise HTTPException(status_code=400, detail="secret_id and value are required")
        try:
            record = vault.put(
                secret_id, str(value),
                name=str(body.get("name") or secret_id),
                provider=str(body.get("provider") or "local-vault"),
                owner=str(body.get("owner") or _actor(current_user)),
                tags=body.get("tags") or [],
                ttl_days=int(body.get("ttl_days") or ft_vault.DEFAULT_TTL_DAYS),
                actor=_actor(current_user),
                targets=body.get("targets") or [],
            )
        except ft_vault.VaultError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        _audited(_actor(current_user), "futuretech.vault.put", secret_id, {"version": record["current_version"]})
        return {"status": "ok", "secret": record}

    @app.delete("/api/futuretech/vault/secrets/{secret_id}")
    async def vault_delete_secret(secret_id: str, current_user: dict = Depends(require_admin)):
        if not vault.delete(secret_id, actor=_actor(current_user)):
            raise HTTPException(status_code=404, detail="Secret not found")
        _audited(_actor(current_user), "futuretech.vault.delete", secret_id, {})
        return {"status": "ok", "secret_id": secret_id}

    @app.get("/api/futuretech/vault/providers")
    async def vault_providers(current_user: dict = Depends(require_viewer)):
        return {"providers": ft_vault.detect_providers()}

    @app.get("/api/futuretech/vault/audit")
    async def vault_audit(limit: int = Query(100, ge=1, le=500),
                          current_user: dict = Depends(require_admin)):
        return {"items": vault.audit_log(limit)}

    # ---------------- multicloud flow ----------------
    def _graph_flows() -> Dict[str, Any]:
        try:
            snapshot = _graph_snapshot(_state(data_dir).graph)
        except Exception:
            snapshot = {"nodes": [], "edges": []}
        return ft.map_multicloud_flows(snapshot.get("nodes", []), snapshot.get("edges", []))

    @app.post("/api/futuretech/multicloud/flow")
    async def multicloud_flow_post(body: dict | None = None, current_user: dict = Depends(require_viewer)):
        body = body or {}
        if body.get("nodes") is not None or body.get("edges") is not None:
            return ft.map_multicloud_flows(body.get("nodes") or [], body.get("edges") or [], body.get("classification") or {})
        return _graph_flows()

    @app.get("/api/futuretech/multicloud/flow")
    async def multicloud_flow_get(current_user: dict = Depends(require_viewer)):
        return _graph_flows()
