"""IRM page API surface used by the enterprise pages of the IRM frontend.

The IRM frontend (``git-shield/frontend``, served through the gateway
as the ``monitor`` service) renders pages for compliance, supply chain, LLM
security, attack paths, ASPM, HA/DR, DAST, policy, remediation and the
enterprise cluster view. Those pages call API paths that never existed in this
build, so every one of them rendered an error state even though most of the
scanner modules *do* exist locally.

This module registers the missing routes. Honesty rules used throughout:

* data is derived only from the local scanners, the local database and
  persisted local state - nothing is invented;
* capabilities that have no local data source (SBOM ingestion, LLM telemetry,
  ASPM application inventory) return empty collections plus an explicit note
  explaining why they are empty;
* actions that need an unavailable external tool or credential fail with an
  advisory message instead of reporting success;
* every response states which engine produced it (``local-rego-subset``,
  ``local-scanner``, ...).
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, HTTPException, Query
from fastapi.responses import Response

from .auth import require_admin, require_analyst, require_feature, require_viewer

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return {f.name: _jsonable(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if hasattr(value, "value"):
        return value.value
    return value


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _matches(row: Dict[str, Any], search: str) -> bool:
    if not search:
        return True
    needle = search.lower()
    return any(needle in _text(value).lower() for value in row.values() if not isinstance(value, (dict, list)))


def _filter_list(rows: List[Dict[str, Any]], search: str, filters: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Apply the search box plus the multi-select filters used by the IRM tables."""
    out = []
    for row in rows:
        if not _matches(row, search):
            continue
        keep = True
        for key, wanted in (filters or {}).items():
            if wanted in (None, "", [], ()):
                continue
            wanted_list = wanted if isinstance(wanted, (list, tuple, set)) else [wanted]
            wanted_list = [str(w).lower() for w in wanted_list if str(w).strip() != ""]
            if not wanted_list:
                continue
            actual = _text(row.get(key)).lower()
            if actual not in wanted_list:
                keep = False
                break
        if keep:
            out.append(row)
    return out


def _limit(rows: List[Dict[str, Any]], limit: Optional[int]) -> List[Dict[str, Any]]:
    if limit and limit > 0:
        return rows[:limit]
    return rows


def _empty_collection(note: str, **extra: Any) -> Dict[str, Any]:
    payload = {
        "data": [],
        "items": [],
        "total": 0,
        "source": "none",
        "note": note,
    }
    payload.update(extra)
    return payload


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def register_irm_api(app) -> None:
    """Register the IRM page routes on the FastAPI application."""

    def state():
        # shares the singletons (graph db, policy engine) with the enterprise
        # extension module so both surfaces report the same state
        from .enterprise_ext import _state

        return _state(Path(os.getenv("GITSHIELD_DATA_DIR") or "data"))

    def compliance_engine():
        from ..scanner.compliance_automation import create_compliance_engine

        return create_compliance_engine()

    def ha_orchestrator():
        from ..scanner.ha_dr import create_ha_dr_orchestrator

        return create_ha_dr_orchestrator({})

    def detection_rules() -> List[Dict[str, Any]]:
        try:
            from ..scanner.rules import builtin_rules

            rules = builtin_rules()
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Could not load detection rules: %s", exc)
            return []
        custom = []
        try:
            from .operations import _custom_rules

            custom = _custom_rules()
        except Exception:
            custom = []
        return list(rules) + list(custom)

    # ======================================================================
    # Compliance
    # ======================================================================
    @app.get("/api/compliance/controls")
    async def compliance_controls(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        engine = compliance_engine()
        engine.assess_all_controls()
        rows = []
        for control in engine.controls.values():
            assessment = None
            for candidate in engine.assessments.values():
                if candidate.control_id == control.control_id:
                    assessment = candidate
                    break
            status = assessment.status.value if assessment else "not_assessed"
            rows.append({
                "control_id": control.control_id,
                "title": control.title,
                "framework": control.framework.value.upper(),
                "status": status,
                "severity": control.priority,
                "score": round(assessment.score, 1) if assessment else 0,
                "evidence": ", ".join(control.evidence_requirements[:3]) or "no evidence types declared",
                "last_tested": assessment.assessed_at if assessment else None,
                "requirement": control.requirement,
                "category": control.category,
                "description": control.description,
            })
        rows = _limit(_filter_list(rows, search, {}), limit)
        return {
            "data": rows,
            "total": len(rows),
            "engine": "local-compliance-checks",
            "note": (
                "Status comes from the local compliance automation checks. Controls without "
                "a configured automated check are reported as not_assessed."
            ),
        }

    @app.post("/api/compliance/controls/{control_id}/assess")
    async def compliance_assess_control(control_id: str, current_user: dict = Depends(require_feature("compliance.manage"))):
        engine = compliance_engine()
        if control_id not in engine.controls:
            raise HTTPException(status_code=404, detail=f"Unknown control: {control_id}")
        try:
            assessment = engine.assess_control(control_id)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Assessment failed: {exc}") from exc
        return {"status": "ok", "assessment": _jsonable(assessment), "engine": "local-compliance-checks"}

    @app.post("/api/compliance/frameworks/{framework}/assess")
    async def compliance_assess_framework(framework: str, current_user: dict = Depends(require_feature("compliance.manage"))):
        from ..scanner.compliance_automation import Framework

        try:
            fw = Framework(str(framework).strip().lower())
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Unknown framework: {framework}")
        engine = compliance_engine()
        try:
            assessments = engine.assess_all_controls(fw)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Assessment failed: {exc}") from exc
        return {
            "status": "ok",
            "framework": fw.value,
            "assessed": len(assessments),
            "results": [_jsonable(a) for a in assessments],
            "engine": "local-compliance-checks",
        }

    # ======================================================================
    # Supply chain
    # ======================================================================
    @app.get("/api/supply-chain/dependencies")
    async def supply_chain_dependencies(
        search: str = Query(""),
        outdated: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        return _empty_collection(
            "No SBOM has been ingested on this machine, so there are no dependency records to show.",
            engine="none",
        )

    @app.get("/api/supply-chain/vulnerabilities")
    async def supply_chain_vulnerabilities(
        search: str = Query(""),
        outdated: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        return _empty_collection(
            "No SBOM has been ingested on this machine, so there is no package vulnerability data to show.",
            engine="none",
        )

    @app.get("/api/supply-chain/policies")
    async def supply_chain_policies(
        search: str = Query(""),
        outdated: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        return _empty_collection(
            "No supply-chain policy set is configured on this machine.",
            engine="none",
        )

    @app.post("/api/supply-chain/scan")
    async def supply_chain_scan(body: Optional[dict] = None, current_user: dict = Depends(require_feature("supplychain.manage"))):
        raise HTTPException(
            status_code=503,
            detail=(
                "Supply-chain scanning needs an ingested SBOM or a reachable registry. "
                "Neither is configured on this machine, so no scan was performed."
            ),
        )

    @app.delete("/api/supply-chain/policies/{policy_id}")
    async def supply_chain_delete_policy(policy_id: str, current_user: dict = Depends(require_feature("supplychain.manage"))):
        raise HTTPException(status_code=404, detail="No supply-chain policy with that id exists")

    # ======================================================================
    # LLM security
    # ======================================================================
    @app.get("/api/llm-security/interactions")
    async def llm_interactions(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        return _empty_collection(
            "No LLM telemetry has been collected on this machine.",
            engine="none",
        )

    @app.get("/api/llm-security/findings")
    async def llm_findings(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        return _empty_collection(
            "No LLM telemetry has been collected on this machine, so there are no LLM findings.",
            engine="none",
        )

    @app.get("/api/llm-security/models")
    async def llm_models(current_user: dict = Depends(require_viewer)):
        return {
            "data": [],
            "items": [],
            "total": 0,
            "engine": "none",
            "note": "No LLM gateway or provider telemetry is configured on this machine.",
        }

    @app.get("/api/llm-security/stats")
    async def llm_stats(current_user: dict = Depends(require_viewer)):
        return {
            "total_interactions": 0,
            "threats_detected": 0,
            "blocked_attacks": 0,
            "rag_leakage_detected": 0,
            "engine": "none",
            "note": "No LLM telemetry has been collected on this machine; all counters are zero.",
        }

    @app.post("/api/llm-security/scan")
    async def llm_scan(body: Optional[dict] = None, current_user: dict = Depends(require_feature("llmsecurity.manage"))):
        raise HTTPException(
            status_code=503,
            detail=(
                "LLM security scanning needs captured model interactions. "
                "No LLM gateway or provider telemetry is configured on this machine."
            ),
        )

    @app.post("/api/llm-security/interactions/{interaction_id}/rescan")
    async def llm_rescan(interaction_id: str, current_user: dict = Depends(require_feature("llmsecurity.manage"))):
        raise HTTPException(status_code=404, detail=f"No stored interaction with id {interaction_id}")

    # ======================================================================
    # Attack paths
    # ======================================================================
    def _graph_nodes() -> List[Dict[str, Any]]:
        from .enterprise_ext import _graph_snapshot

        snapshot = _graph_snapshot(state().graph)
        rows = []
        for node in snapshot["nodes"]:
            properties = node.get("properties") or {}
            rows.append({
                "id": node.get("id", ""),
                "type": node.get("type", "unknown"),
                "name": properties.get("name") or node.get("id", ""),
                "criticality": properties.get("criticality") or properties.get("sensitivity") or "medium",
                "connections": 0,
            })
        return rows

    def _graph_edges() -> List[Dict[str, Any]]:
        from .enterprise_ext import _graph_snapshot

        snapshot = _graph_snapshot(state().graph)
        rows = []
        for edge in snapshot["edges"]:
            properties = edge.get("properties") or {}
            rows.append({
                "id": str(edge.get("id", "")),
                "source": edge.get("source", ""),
                "target": edge.get("target", ""),
                "type": edge.get("type", "unknown"),
                "risk": properties.get("risk", properties.get("risk_score", 0)),
            })
        return rows

    def _stored_attack_paths() -> List[Dict[str, Any]]:
        """Attack paths previously stored in the local graph database."""
        import sqlite3

        graph = state().graph
        db_path = getattr(graph, "db_path", None)
        if not db_path or not Path(db_path).exists():
            return []
        rows = []
        try:
            with sqlite3.connect(db_path) as conn:
                conn.row_factory = sqlite3.Row
                for row in conn.execute("SELECT * FROM attack_paths ORDER BY created_at DESC LIMIT 500"):
                    item = dict(row)
                    for key in ("nodes", "edges", "techniques", "mitre_techniques"):
                        value = item.get(key)
                        if isinstance(value, str):
                            try:
                                item[key] = json.loads(value)
                            except Exception:
                                item[key] = [] if key != "nodes" else [value]
                    rows.append(item)
        except sqlite3.Error as exc:
            logger.warning("Could not read stored attack paths: %s", exc)
            return []
        return rows

    def _attack_path_row(path: Dict[str, Any], index: int) -> Dict[str, Any]:
        nodes = path.get("nodes") or []
        techniques = path.get("techniques") or path.get("mitre_techniques") or []
        if isinstance(techniques, str):
            techniques = [techniques]
        return {
            "id": path.get("path_id") or f"path-{index}",
            "entry_point": path.get("entry_point") or (nodes[0] if nodes else ""),
            "target": path.get("crown_jewel") or (nodes[-1] if nodes else ""),
            "risk_score": path.get("risk_score") or 0,
            "steps": len(nodes),
            "techniques": ", ".join(str(t) for t in techniques),
            "status": "open",
            "discovered_at": path.get("created_at") or _now(),
        }

    @app.get("/api/attack-paths")
    async def attack_paths(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        graph = state().graph
        summary = graph.get_summary()
        rows = [_attack_path_row(path, index) for index, path in enumerate(_stored_attack_paths())]
        if not rows:
            nodes = _graph_nodes()
            entries = [n["id"] for n in nodes if "entry" in str(n.get("type", "")).lower()]
            jewels = [n["id"] for n in nodes if "jewel" in str(n.get("type", "")).lower()]
            if entries and jewels:
                for index, path in enumerate(graph.find_attack_paths(entries, jewels, 6)):
                    rows.append(_attack_path_row(_jsonable(path), index))
        rows = _limit(_filter_list(rows, search, {}), limit)
        return {
            "data": rows,
            "total": len(rows),
            "graph_summary": summary,
            "engine": "local-graph-db",
            "note": (
                "Attack paths come from the local graph database. "
                "Paths need entry-point and crown-jewel nodes to be present in that graph."
            ),
        }

    @app.get("/api/attack-paths/nodes")
    async def attack_path_nodes(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _graph_nodes()
        edges = _graph_edges()
        connections = {}
        for edge in edges:
            connections[edge["source"]] = connections.get(edge["source"], 0) + 1
            connections[edge["target"]] = connections.get(edge["target"], 0) + 1
        for row in rows:
            row["connections"] = connections.get(row["id"], 0)
        rows = _limit(_filter_list(rows, search, {}), limit)
        return {"data": rows, "total": len(rows), "engine": "local-graph-db"}

    @app.get("/api/attack-paths/edges")
    async def attack_path_edges(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _limit(_filter_list(_graph_edges(), search, {}), limit)
        return {"data": rows, "total": len(rows), "engine": "local-graph-db"}

    @app.get("/api/attack-paths/graph")
    async def attack_path_graph(current_user: dict = Depends(require_viewer)):
        return {
            "nodes": _graph_nodes(),
            "edges": _graph_edges(),
            "summary": state().graph.get_summary(),
            "engine": "local-graph-db",
        }

    @app.post("/api/attack-paths/find")
    async def attack_paths_find(body: dict, current_user: dict = Depends(require_feature("attackpaths.manage"))):
        entries = [str(x).strip() for x in (body.get("entry_points") or []) if str(x).strip()]
        jewels = [str(x).strip() for x in (body.get("crown_jewels") or []) if str(x).strip()]
        if not entries or not jewels:
            raise HTTPException(status_code=400, detail="entry_points and crown_jewels are required")
        max_depth = int(body.get("max_depth") or 6)
        paths = state().graph.find_attack_paths(entries, jewels, max_depth)
        rows = [_attack_path_row(_jsonable(path), index) for index, path in enumerate(paths)]
        return {"data": rows, "total": len(rows), "engine": "local-graph-db"}

    # ======================================================================
    # ASPM
    # ======================================================================
    @app.get("/api/aspm/applications")
    async def aspm_applications(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        return _empty_collection(
            "No application inventory is connected on this machine, so there are no applications to show.",
            engine="none",
        )

    @app.get("/api/aspm/findings")
    async def aspm_findings(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        return _empty_collection(
            "No application inventory is connected on this machine, so there are no ASPM findings.",
            engine="none",
        )

    @app.get("/api/aspm/components")
    async def aspm_components(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        return _empty_collection(
            "No application inventory is connected on this machine, so there are no components to show.",
            engine="none",
        )

    @app.get("/api/aspm/risk")
    async def aspm_risk(current_user: dict = Depends(require_viewer)):
        return {
            "data": [],
            "items": [],
            "total": 0,
            "average_risk_score": 0,
            "critical_applications": 0,
            "engine": "none",
            "note": "No application inventory is connected on this machine; risk metrics are zero.",
        }

    @app.post("/api/aspm/applications/{application_id}/scan")
    async def aspm_scan(application_id: str, current_user: dict = Depends(require_feature("aspm.manage"))):
        raise HTTPException(
            status_code=503,
            detail=(
                "ASPM scanning needs a connected application inventory. "
                "No inventory provider is configured on this machine."
            ),
        )

    # ======================================================================
    # HA / DR
    # ======================================================================
    def _ha_replica_rows() -> List[Dict[str, Any]]:
        orchestrator = ha_orchestrator()
        status = orchestrator.get_cluster_status()
        lag = status.get("replication_lag") or {}
        rows = []
        for replica in status.get("replicas") or []:
            name = _text(replica)
            rows.append({
                "id": name,
                "name": name,
                "region": "local",
                "status": "configured",
                "lag": lag.get(name, -1),
                "last_sync": status.get("timestamp"),
                "role": "replica",
            })
        return rows

    def _ha_backup_rows() -> List[Dict[str, Any]]:
        orchestrator = ha_orchestrator()
        orchestrator.backup.load_jobs()
        rows = []
        for job in orchestrator.backup.jobs.values():
            rows.append({
                "id": job.job_id,
                "name": job.name,
                "schedule": job.schedule,
                "last_run": job.last_run,
                "status": job.last_status,
                "size": 0,
                "destination": job.destination,
                "enabled": job.enabled,
            })
        return rows

    @app.get("/api/ha/replicas")
    async def ha_replicas(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _limit(_filter_list(_ha_replica_rows(), search, {}), limit)
        return {
            "data": rows,
            "total": len(rows),
            "engine": "local-ha-orchestrator",
            "note": "Replicas are the database paths configured in the local HA orchestrator.",
        }

    @app.get("/api/ha/backups")
    async def ha_backups(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _limit(_filter_list(_ha_backup_rows(), search, {}), limit)
        return {
            "data": rows,
            "total": len(rows),
            "engine": "local-ha-orchestrator",
            "note": "Backup jobs are loaded from the local backup job directory.",
        }

    @app.get("/api/ha/health")
    async def ha_health(current_user: dict = Depends(require_viewer)):
        orchestrator = ha_orchestrator()
        raw = orchestrator.health.run_checks()
        rows = []
        for name, check in (raw.get("checks") or {}).items():
            healthy = check.get("healthy")
            rows.append({
                "component": name,
                "status": "healthy" if healthy else ("degraded" if check.get("critical") is False else "unhealthy"),
                "last_check": check.get("timestamp"),
                "details": check.get("error") or f"{check.get('duration_ms', 0)} ms",
            })
        return {
            "data": rows,
            "items": rows,
            "total": len(rows),
            "overall_healthy": raw.get("overall_healthy"),
            "status": "healthy" if raw.get("overall_healthy") else "degraded",
            "checks": raw.get("checks"),
            "timestamp": raw.get("timestamp"),
            "engine": "local-ha-orchestrator",
        }

    @app.post("/api/ha/replicas/sync")
    async def ha_replica_sync(current_user: dict = Depends(require_feature("ha.manage"))):
        orchestrator = ha_orchestrator()
        results = orchestrator.replication.sync_replicas()
        return {"status": "ok", "results": results, "engine": "local-ha-orchestrator"}

    @app.post("/api/ha/replicas/{replica_id}/failover")
    async def ha_failover(replica_id: str, current_user: dict = Depends(require_feature("ha.manage"))):
        orchestrator = ha_orchestrator()
        success = orchestrator.failover(replica_id)
        if not success:
            raise HTTPException(
                status_code=400,
                detail=f"Failover to {replica_id} did not complete; the local orchestrator reported a failure.",
            )
        return {"status": "ok", "replica_id": replica_id, "failover_executed": True}

    @app.post("/api/ha/backups/{backup_id}/run")
    async def ha_run_backup(backup_id: str, current_user: dict = Depends(require_feature("ha.manage"))):
        orchestrator = ha_orchestrator()
        orchestrator.backup.load_jobs()
        if backup_id not in orchestrator.backup.jobs:
            raise HTTPException(status_code=404, detail=f"No backup job with id {backup_id}")
        result = orchestrator.backup.run_job(backup_id)
        if not result.get("success"):
            raise HTTPException(status_code=400, detail=result.get("error") or "Backup run failed")
        return {"status": "ok", "backup": result}

    @app.get("/api/ha/failover-history")
    async def ha_failover_history(current_user: dict = Depends(require_viewer)):
        """Failover events recorded as primary-database copies on disk.

        A failover in the local HA orchestrator copies the current primary
        database to ``<primary>.failover_<timestamp>`` before promoting a
        replica, so those files are the real failover history.
        """
        orchestrator = ha_orchestrator()
        primary = Path(getattr(orchestrator.replication, "primary_db", "./data/gitshield.db"))
        rows = []
        if primary.parent.exists():
            for path in sorted(primary.parent.glob(f"{primary.name}.failover_*"),
                               key=lambda p: p.stat().st_mtime, reverse=True)[:50]:
                stat = path.stat()
                rows.append({
                    "id": path.name,
                    "created_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                    "size_bytes": stat.st_size,
                    "source": str(primary),
                })
        return {
            "data": rows,
            "items": rows,
            "total": len(rows),
            "engine": "local-ha-orchestrator",
            "note": ("Failover history is the set of database copies the local orchestrator "
                     "wrote when a replica was promoted."),
        }

    # ======================================================================
    # Enterprise cluster view
    # ======================================================================
    @app.get("/api/enterprise/clusters")
    async def enterprise_clusters(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        orchestrator = ha_orchestrator()
        status = orchestrator.get_cluster_status()
        rows = [{
            "id": status.get("node_id", "node-1"),
            "name": status.get("node_id", "node-1"),
            "region": "local",
            "status": status.get("role", "primary"),
            "nodes": 1 + len(status.get("replicas") or []),
            "cpu_usage": 0,
            "memory_usage": 0,
        }]
        rows = _limit(_filter_list(rows, search, {}), limit)
        return {"data": rows, "total": len(rows), "engine": "local-ha-orchestrator"}

    @app.get("/api/enterprise/nodes")
    async def enterprise_nodes(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        orchestrator = ha_orchestrator()
        status = orchestrator.get_cluster_status()
        rows = [{
            "id": status.get("node_id", "node-1"),
            "name": status.get("node_id", "node-1"),
            "role": status.get("role", "primary"),
            "status": "active",
            "cpu": 0,
            "memory": 0,
            "pods": 0,
        }]
        for replica in status.get("replicas") or []:
            rows.append({
                "id": _text(replica),
                "name": _text(replica),
                "role": "replica",
                "status": "configured",
                "cpu": 0,
                "memory": 0,
                "pods": 0,
            })
        rows = _limit(_filter_list(rows, search, {}), limit)
        return {"data": rows, "total": len(rows), "engine": "local-ha-orchestrator"}

    @app.get("/api/enterprise/replicas")
    async def enterprise_replicas(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _limit(_filter_list(_ha_replica_rows(), search, {}), limit)
        return {"data": rows, "total": len(rows), "engine": "local-ha-orchestrator"}

    @app.get("/api/enterprise/backups")
    async def enterprise_backups(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _limit(_filter_list(_ha_backup_rows(), search, {}), limit)
        return {"data": rows, "total": len(rows), "engine": "local-ha-orchestrator"}

    @app.get("/api/enterprise/ha")
    async def enterprise_ha(current_user: dict = Depends(require_viewer)):
        orchestrator = ha_orchestrator()
        return {
            "status": orchestrator.get_cluster_status(),
            "health": orchestrator.health.run_checks(),
            "engine": "local-ha-orchestrator",
        }

    # ======================================================================
    # DAST
    # ======================================================================
    def _dast_store_path() -> Path:
        data_dir = Path(os.getenv("GITSHIELD_DATA_DIR") or "data")
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir / "irm_dast_scans.json"

    def _dast_load() -> List[Dict[str, Any]]:
        path = _dast_store_path()
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _dast_save(rows: List[Dict[str, Any]]) -> None:
        try:
            _dast_store_path().write_text(json.dumps(rows, indent=2, default=str), encoding="utf-8")
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Could not persist DAST scan history: %s", exc)

    @app.get("/api/dast/scans")
    async def dast_scans(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _dast_load()
        rows = _limit(_filter_list(rows, search, {}), limit)
        return {
            "data": rows,
            "total": len(rows),
            "engine": "local-dast-scanner",
            "note": "DAST runs started from this dashboard are recorded locally.",
        }

    @app.get("/api/dast/findings")
    async def dast_findings(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        findings = []
        for scan in _dast_load():
            for finding in scan.get("findings", []) or []:
                findings.append(finding)
        findings = _limit(_filter_list(findings, search, {}), limit)
        return {"data": findings, "total": len(findings), "engine": "local-dast-scanner"}

    @app.get("/api/dast/config")
    async def dast_config(current_user: dict = Depends(require_viewer)):
        tools = {}
        try:
            from ..scanner.dast_scanner import ZAPScanner

            tools = {"zap": ZAPScanner().is_available(), "custom": True}
        except Exception as exc:
            logger.warning("DAST tool status unavailable: %s", exc)
            tools = {"zap": False, "custom": False}
        return {
            "data": {
                "scanners": tools,
                "default_timeout": 10,
                "require_explicit_target": True,
            },
            "tools": tools,
            "all_available": bool(tools.get("zap")),
            "engine": "local-dast-scanner",
            "note": "Only the locally available DAST scanners are listed; missing tools are reported as unavailable.",
        }

    @app.post("/api/dast/scans")
    async def dast_start_scan(body: dict, current_user: dict = Depends(require_feature("dast.manage"))):
        target = str(body.get("target") or body.get("target_url") or "").strip()
        if not target:
            raise HTTPException(status_code=400, detail="target is required")
        # H17 (2026-12-26 audit): the target is fetched server-side - refuse
        # http(s) targets that resolve to private/loopback/link-local
        # addresses (cloud-metadata pivots). Operators who legitimately scan
        # internal hosts can opt in with GITSHIELD_DAST_ALLOW_PRIVATE=true.
        import os as _os
        from urllib.parse import urlparse as _urlparse
        from ..scanner.path_guard import PathGuardError as _PathGuardError
        from ..scanner.path_guard import assert_public_host as _assert_public_host
        _parsed_target = _urlparse(target)
        if _parsed_target.scheme not in {"http", "https"} or not _parsed_target.hostname:
            raise HTTPException(status_code=400, detail="target must be an http(s) URL with a host")
        if _os.getenv("GITSHIELD_DAST_ALLOW_PRIVATE", "").lower() not in {"1", "true", "yes"}:
            try:
                _assert_public_host(_parsed_target.hostname, _parsed_target.port)
            except _PathGuardError as _exc:
                raise HTTPException(status_code=400, detail=str(_exc))
        scan_type = str(body.get("type") or "active").strip().lower()
        started = _now()
        try:
            from ..scanner.dast_scanner import create_dast_orchestrator

            orchestrator = create_dast_orchestrator(dict(body.get("config") or {}))
            use_zap = bool(body.get("use_zap", False))
            use_custom = bool(body.get("use_custom", True))
            raw_findings = orchestrator.scan_target(target, str(body.get("repo") or ""), use_zap, use_custom)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"DAST scan failed: {exc}") from exc

        findings = []
        for finding in raw_findings or []:
            data = _jsonable(finding)
            findings.append({
                "id": f"dast-{uuid.uuid4().hex[:10]}",
                "scan_id": "",
                "url": data.get("url", ""),
                "parameter": data.get("parameter", ""),
                "method": data.get("method", "GET"),
                "vulnerability": data.get("rule_name") or data.get("rule_id", ""),
                "severity": data.get("severity", "medium"),
                "confidence": data.get("confidence", 0),
            })
        scan_id = f"dast-{uuid.uuid4().hex[:10]}"
        for finding in findings:
            finding["scan_id"] = scan_id
        completed = _now()
        record = {
            "id": scan_id,
            "target": target,
            "status": "completed",
            "type": scan_type,
            "started_at": started,
            "completed_at": completed,
            "duration": 0,
            "vulnerabilities": len(findings),
            "findings": findings,
        }
        rows = _dast_load()
        rows.insert(0, record)
        _dast_save(rows[:200])
        return {"status": "ok", "scan": record, "engine": "local-dast-scanner"}

    @app.post("/api/dast/scans/{scan_id}/stop")
    async def dast_stop_scan(scan_id: str, current_user: dict = Depends(require_feature("dast.manage"))):
        rows = _dast_load()
        for record in rows:
            if record.get("id") == scan_id:
                if record.get("status") in {"completed", "failed"}:
                    raise HTTPException(status_code=409, detail=f"Scan {scan_id} already finished")
                record["status"] = "stopped"
                record["completed_at"] = _now()
                _dast_save(rows)
                return {"status": "ok", "scan_id": scan_id}
        raise HTTPException(status_code=404, detail=f"No scan with id {scan_id}")

    # ======================================================================
    # Policy
    # ======================================================================
    def _policy_rows() -> List[Dict[str, Any]]:
        engine = state().policies
        rows = []
        for rule in engine.list_policies():
            rows.append({
                "id": rule.rule_id,
                "name": rule.name,
                "type": rule.scope.value,
                "severity": rule.severity,
                "status": "active" if rule.enabled else "disabled",
                "framework": rule.decision.value,
                "rules_count": 1,
                "last_evaluated": rule.updated_at,
                "description": rule.description,
            })
        return rows

    def _policy_rule_rows() -> List[Dict[str, Any]]:
        rows = []
        for rule in detection_rules():
            category = _text(rule.get("category") or "secret")
            rows.append({
                "id": rule.get("id", ""),
                "name": rule.get("name", rule.get("id", "")),
                "policy": f"{category}-detection",
                "severity": rule.get("severity", "medium"),
                "language": "any",
                "status": "active",
                "category": category,
            })
        return rows

    @app.get("/api/policy")
    async def list_policy(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _limit(_filter_list(_policy_rows(), search, {}), limit)
        engine = state().policies
        opa_available = bool(getattr(engine.opa, "_cli_available", False) or engine.opa.use_server)
        return {
            "data": rows,
            "total": len(rows),
            "engine": "opa" if opa_available else "local-rego-subset",
            "note": (
                "Policies come from the local policy engine. "
                + ("OPA is available." if opa_available else
                   "OPA is not installed, so the documented local Rego subset is used instead.")
            ),
        }

    @app.get("/api/policy/rules")
    async def list_policy_rules(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        rows = _limit(_filter_list(_policy_rule_rows(), search, {}), limit)
        return {
            "data": rows,
            "total": len(rows),
            "engine": "local-rule-catalog",
            "note": "Rules are the built-in and custom detection rules loaded by the local scanner.",
        }

    @app.get("/api/policy/evaluations")
    async def list_policy_evaluations(current_user: dict = Depends(require_viewer)):
        rows = []
        engine = state().policies
        for rule in engine.list_policies():
            rows.append({
                "id": f"eval-{rule.rule_id}",
                "policy_id": rule.rule_id,
                "policy": rule.name,
                "decision": rule.decision.value,
                "severity": rule.severity,
                "status": "not_evaluated",
                "evaluated_at": rule.updated_at,
            })
        return {
            "data": rows,
            "total": len(rows),
            "engine": "local-policy-engine",
            "note": "Evaluations are listed for the configured policies; run an evaluation to refresh them.",
        }

    @app.post("/api/policy/{policy_id}/evaluate")
    async def evaluate_policy(policy_id: str, body: Optional[dict] = None, current_user: dict = Depends(require_feature("policy.manage"))):
        engine = state().policies
        if engine.get_policy(policy_id) is None:
            raise HTTPException(status_code=404, detail=f"No policy with id {policy_id}")
        input_data = (body or {}).get("input") or {}
        try:
            result = engine.evaluate(policy_id, input_data)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Policy evaluation failed: {exc}") from exc
        return {"status": "ok", "result": _jsonable(result), "engine": "local-policy-engine"}

    @app.post("/api/policy/evaluate-all")
    async def evaluate_all_policies(body: Optional[dict] = None, current_user: dict = Depends(require_feature("policy.manage"))):
        engine = state().policies
        input_data = (body or {}).get("input") or {}
        try:
            results = engine.evaluate_all(input_data)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Policy evaluation failed: {exc}") from exc
        return {
            "status": "ok",
            "results": [_jsonable(r) for r in results],
            "total": len(results),
            "engine": "local-policy-engine",
        }

    @app.post("/api/policy")
    async def create_policy(body: dict, current_user: dict = Depends(require_feature("policy.manage"))):
        from ..scanner.policy_engine import PolicyDecision, PolicyRule, PolicyScope

        name = str(body.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        rego = body.get("rego")
        if not isinstance(rego, str) or not rego.strip():
            raise HTTPException(
                status_code=400,
                detail="rego is required - the local policy engine evaluates Rego policies",
            )
        try:
            decision = PolicyDecision(str(body.get("decision") or "deny").lower())
            scope = PolicyScope(str(body.get("scope") or "global").lower())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid decision or scope") from exc
        rule_id = str(body.get("rule_id") or f"policy_{uuid.uuid4().hex[:10]}")
        rule = PolicyRule(
            rule_id=rule_id,
            name=name,
            description=str(body.get("description") or ""),
            scope=scope,
            decision=decision,
            severity=str(body.get("severity") or "medium"),
            rego=rego,
            natural_language=str(body.get("natural_language") or ""),
        )
        if not state().policies.add_policy(rule):
            raise HTTPException(status_code=400, detail="Policy could not be saved")
        return {"status": "ok", "policy": _jsonable(rule), "engine": "local-policy-engine"}

    @app.delete("/api/policy/{policy_id}")
    async def delete_policy(policy_id: str, current_user: dict = Depends(require_feature("policy.manage"))):
        engine = state().policies
        if engine.get_policy(policy_id) is None:
            raise HTTPException(status_code=404, detail=f"No policy with id {policy_id}")
        removed = False
        policies_path = getattr(engine.opa, "policies_path", None)
        if policies_path is not None:
            for suffix in (".rego", ".meta.json"):
                path = Path(policies_path) / f"{policy_id}{suffix}"
                try:
                    if path.exists():
                        path.unlink()
                        removed = True
                except OSError as exc:
                    raise HTTPException(status_code=400, detail=f"Could not remove policy file: {exc}") from exc
        engine.policies.pop(policy_id, None)
        if not removed:
            raise HTTPException(
                status_code=400,
                detail="Policy metadata could not be removed from the local policy store",
            )
        return {"status": "ok", "policy_id": policy_id}

    @app.delete("/api/policy/rules/{rule_id}")
    async def delete_policy_rule(rule_id: str, current_user: dict = Depends(require_feature("policy.manage"))):
        rows = _policy_rule_rows()
        if not any(row["id"] == rule_id for row in rows):
            raise HTTPException(status_code=404, detail=f"No detection rule with id {rule_id}")
        raise HTTPException(
            status_code=405,
            detail=(
                "Built-in detection rules cannot be deleted from the dashboard. "
                "Edit the rule catalog or remove the custom rule file instead."
            ),
        )

    # ======================================================================
    # Repository / scan detail views
    # ======================================================================
    @app.get("/api/repositories/{repo_id}/findings")
    async def repository_findings(repo_id: int, limit: int = Query(1000, ge=1, le=5000),
                                  current_user: dict = Depends(require_viewer)):
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        try:
            from .operations import _rows  # type: ignore

            rows = _rows(connection.execute("""
                SELECT f.id, f.severity, f.status, f.rule_id, f.rule_name, f.category,
                       f.file_path, f.file_url, f.risk_score, f.evidence_redacted,
                       f.first_seen_at, f.last_seen_at, f.commit_sha,
                       r.repo_full_name AS repository, u.github_username
                FROM findings f
                LEFT JOIN repositories r ON r.id = f.repository_id
                LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
                WHERE f.repository_id = ?
                ORDER BY f.first_seen_at DESC LIMIT ?
            """, (repo_id, limit)))
        finally:
            connection.close()
        return {"data": rows, "items": rows, "total": len(rows), "repository_id": repo_id}

    @app.get("/api/repositories/{repo_id}/scans")
    async def repository_scans(repo_id: int, limit: int = Query(100, ge=1, le=500),
                               current_user: dict = Depends(require_viewer)):
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        try:
            from .operations import _rows  # type: ignore

            rows = _rows(connection.execute("""
                SELECT DISTINCT s.id, s.scan_uuid, s.started_at, s.completed_at, s.status,
                       s.total_findings
                FROM scans s JOIN findings f ON f.scan_id = s.id
                WHERE f.repository_id = ?
                ORDER BY s.started_at DESC LIMIT ?
            """, (repo_id, limit)))
        finally:
            connection.close()
        return {"data": rows, "items": rows, "total": len(rows), "repository_id": repo_id}

    @app.get("/api/scans/{scan_id}/findings")
    async def scan_findings(scan_id: str, limit: int = Query(1000, ge=1, le=5000),
                            current_user: dict = Depends(require_viewer)):
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        select = """
            SELECT f.id, f.severity, f.status, f.rule_id, f.rule_name, f.category,
                   f.file_path, f.file_url, f.risk_score, f.evidence_redacted,
                   f.first_seen_at, f.last_seen_at, f.commit_sha,
                   r.repo_full_name AS repository, u.github_username
            FROM findings f
            LEFT JOIN repositories r ON r.id = f.repository_id
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN scans s ON s.id = f.scan_id
            WHERE {where}
            ORDER BY f.first_seen_at DESC LIMIT ?
        """
        try:
            from .operations import _rows  # type: ignore

            if str(scan_id).isdigit():
                rows = _rows(connection.execute(
                    select.format(where="f.scan_id = ?"), (int(scan_id), limit)))
            else:
                rows = _rows(connection.execute(
                    select.format(where="s.scan_uuid = ?"), (str(scan_id), limit)))
        finally:
            connection.close()
        return {"data": rows, "items": rows, "total": len(rows), "scan_id": scan_id}

    # ======================================================================
    # Remediation
    # ======================================================================
    @app.get("/api/remediation")
    async def list_remediations(
        search: str = Query(""),
        limit: int = Query(1000, ge=1, le=5000),
        current_user: dict = Depends(require_viewer),
    ):
        """Remediation plans derived from the local remediation action table."""
        rows = []
        try:
            from .operations import _rows  # type: ignore

            connection = _db_connection()
            if connection is not None:
                rows = _rows(connection.execute("""
                    SELECT ra.*, f.rule_name, f.severity, r.repo_full_name, f.file_path
                    FROM remediation_actions ra
                    LEFT JOIN findings f ON f.id = ra.finding_id
                    LEFT JOIN repositories r ON r.id = f.repository_id
                    ORDER BY ra.created_at DESC LIMIT 500
                """))
                connection.close()
        except Exception as exc:
            logger.warning("Could not read remediation plans: %s", exc)
            rows = []
        plans = [{
            "id": row.get("id") or row.get("action_id"),
            "finding_id": row.get("finding_id"),
            "type": row.get("action_type") or row.get("type") or "rotation",
            "status": row.get("status") or "pending",
            "assignee": row.get("assigned_to") or row.get("assignee") or "unassigned",
            "created_at": row.get("created_at"),
            "completed_at": row.get("completed_at"),
            "rule_name": row.get("rule_name"),
            "severity": row.get("severity"),
            "repository": row.get("repo_full_name"),
            "file_path": row.get("file_path"),
        } for row in rows]
        plans = _limit(_filter_list(plans, search, {}), limit)
        return {
            "data": plans,
            "total": len(plans),
            "engine": "local-remediation-table",
            "note": "Remediation plans are the locally stored remediation actions.",
        }

    @app.get("/api/remediation/templates")
    async def remediation_templates(current_user: dict = Depends(require_viewer)):
        templates = [
            {"id": "rotate_credential", "name": "Rotate credential", "type": "rotation",
             "description": "Rotate the exposed credential and attach evidence of the rotation."},
            {"id": "remove_secret", "name": "Remove secret from repository", "type": "removal",
             "description": "Remove the exposed secret from the repository history."},
            {"id": "add_ignore_rule", "name": "Add allowlist entry", "type": "allowlist",
             "description": "Allowlist the finding after it has been reviewed."},
            {"id": "open_pull_request", "name": "Open pull request", "type": "pull_request",
             "description": "Requires a GitHub App installation with repository write access."},
        ]
        return {
            "data": templates,
            "items": templates,
            "total": len(templates),
            "engine": "local-templates",
            "note": "Templates describe the remediation actions this build can record; execution still needs a configured webhook or manual action.",
        }

    @app.post("/api/remediation/{remediation_id}/execute")
    async def execute_remediation(remediation_id: str, current_user: dict = Depends(require_feature("remediation.manage"))):
        webhook = os.getenv("REMEDIATION_WEBHOOK_URL", "").strip()
        if not webhook:
            raise HTTPException(
                status_code=503,
                detail=(
                    "No remediation webhook is configured. "
                    "Rotate the credential manually and attach evidence instead of reporting a completed fix."
                ),
            )
        raise HTTPException(
            status_code=503,
            detail="Remediation execution through the webhook is not available in this build; record the action manually.",
        )

    @app.post("/api/remediation/actions/{action_id}/rollback")
    async def rollback_remediation_action(action_id: str, current_user: dict = Depends(require_feature("remediation.manage"))):
        raise HTTPException(
            status_code=503,
            detail="Rolling back a remediation action is not available in this build; the action history stays as recorded.",
        )

    @app.post("/api/remediation/actions/{action_id}/retry")
    async def retry_remediation_action(action_id: str, current_user: dict = Depends(require_feature("remediation.manage"))):
        raise HTTPException(
            status_code=503,
            detail="Retrying a remediation action needs a configured remediation webhook; none is set on this machine.",
        )

    @app.post("/api/remediation/{remediation_id}/approve")
    async def approve_remediation(remediation_id: str, current_user: dict = Depends(require_feature("remediation.manage"))):
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Remediation storage is unavailable")
        try:
            cursor = connection.execute(
                "UPDATE remediation_actions SET status = 'approved' WHERE id = ?", (remediation_id,)
            )
            connection.commit()
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail=f"No remediation action with id {remediation_id}")
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=400, detail=f"Could not approve remediation: {exc}") from exc
        connection.close()
        return {"status": "ok", "id": remediation_id, "state": "approved"}


def _db_connection():
    """Best effort access to the dashboard database (optional)."""
    try:
        from .app import get_db_connection  # imported lazily to avoid a cycle

        return get_db_connection()
    except Exception:
        return None
