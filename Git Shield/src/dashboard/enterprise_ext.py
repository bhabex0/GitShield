"""Extended enterprise feature routes.

Wires scanner modules that previously existed on disk but had no API/UI
surface: DSPM discovery, graph/lineage/CIEM/KSPM, vector search, UEBA stream
processing, eBPF status, policy authoring, AI remediation plans, GitHub App and
PagerDuty integrations, plus compliance framework discovery.

Honesty rules used throughout this module:

* external binaries/providers are reported as unavailable rather than faked;
* eBPF only produces synthetic events when simulation is explicitly requested;
* AI remediation execution fails with an advisory message instead of claiming
  files were changed or pull requests opened;
* policy evaluation falls back to a documented local Rego subset and labels the
  engine used in every result.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, HTTPException, Query
from fastapi.responses import Response

from .auth import require_admin, require_analyst, require_viewer
from .audit import write_audit

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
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


def _audit(conn: sqlite3.Connection, actor: str, event_type: str,
           entity_type: str, entity_id: str, details: Dict[str, Any]) -> None:
    try:
        write_audit(conn, actor, event_type, entity_type, str(entity_id), details)
    except sqlite3.Error:
        logger.debug("audit log unavailable", exc_info=True)


def _ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS dspm_assets (
            asset_id TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS enterprise_scans (
            scan_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            summary_json TEXT,
            errors_json TEXT
        );
        CREATE TABLE IF NOT EXISTS ai_remediation_state (
            plan_id TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_enterprise_scans_status ON enterprise_scans(status);
        """
    )
    conn.commit()


class _State:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._dspm = None
        self._vector = None
        self._graph = None
        self._stream = None
        self._ebpf = None
        self._policies = None
        self._ai = None

    # -- lazy singletons -------------------------------------------------
    @property
    def dspm(self):
        if self._dspm is None:
            from ..scanner.dspm_discovery import create_dspm_discovery
            self._dspm = create_dspm_discovery()
            self._load_dspm_assets()
        return self._dspm

    def _load_dspm_assets(self):
        from ..scanner.dspm_discovery import DataAsset
        path = self.data_dir / "dspm_assets.json"
        if not path.exists():
            return
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
            valid = {f.name for f in dataclasses.fields(DataAsset)}
            for item in items:
                if isinstance(item, dict) and "asset_id" in item:
                    self._dspm.assets[item["asset_id"]] = DataAsset(
                        **{k: v for k, v in item.items() if k in valid}
                    )
        except Exception as exc:
            logger.warning("Failed to load DSPM assets: %s", exc)

    def save_dspm_assets(self):
        try:
            items = [_jsonable(a) for a in self.dspm.assets.values()]
            (self.data_dir / "dspm_assets.json").write_text(
                json.dumps(items, indent=2, default=str), encoding="utf-8"
            )
        except Exception as exc:
            logger.warning("Failed to persist DSPM assets: %s", exc)

    @property
    def vector(self):
        if self._vector is None:
            from ..scanner.vector_db import create_vector_db
            self._vector = create_vector_db(str(self.data_dir / "vector.db"))
        return self._vector

    @property
    def graph(self):
        if self._graph is None:
            from ..scanner.graph_db import create_graph_db
            self._graph = create_graph_db(str(self.data_dir / "graph.db"))
        return self._graph

    @property
    def stream(self):
        if self._stream is None:
            from ..scanner.stream_processor import (
                DetectionRule, EventType, create_stream_processor,
            )
            processor = create_stream_processor()

            sensitive_markers = (
                "secret", "credential", "password", "token", "id_rsa",
                "/etc/shadow", "/etc/passwd", ".env", "customer", "pii",
                "payment", "card", "dump", "backup",
            )

            sensitive = DetectionRule(
                "ueba_sensitive_access",
                "Sensitive resource access",
                "User accessed a resource that looks like secrets, PII or payment data",
                severity="high",
            )
            sensitive.add_condition(
                lambda e: e.event_type in {
                    EventType.FILE_READ, EventType.FILE_WRITE, EventType.FILE_DELETE,
                    EventType.DB_QUERY, EventType.DB_EXPORT, EventType.DATA_DOWNLOAD,
                } and any(
                    marker in (e.target + " " + json.dumps(e.metadata, default=str)).lower()
                    for marker in sensitive_markers
                )
            )
            sensitive.set_group_by(["source"])

            privilege = DetectionRule(
                "ueba_privilege_change",
                "Privilege or destructive action",
                "Permission change, delete or admin action observed",
                severity="medium",
            )
            privilege.add_condition(
                lambda e: e.event_type == EventType.PERMISSION_CHANGE
                or any(word in (e.action or "").lower() for word in ("admin", "delete", "export", "grant"))
            )
            privilege.set_group_by(["source"])

            bulk = DetectionRule(
                "ueba_bulk_download",
                "Bulk data download",
                "Multiple download/export events from one identity",
                severity="high",
            )
            bulk.add_condition(
                lambda e: e.event_type in {EventType.DATA_DOWNLOAD, EventType.DB_EXPORT}
            )
            bulk.set_group_by(["source"])
            bulk.min_occurrences = 3

            for rule in (sensitive, privilege, bulk):
                processor.add_rule(rule)
            self._stream = processor
        return self._stream

    @property
    def ebpf(self):
        if self._ebpf is None:
            from ..scanner.ebpf_sensors import create_ebpf_sensor_manager
            self._ebpf = create_ebpf_sensor_manager({"simulation": False})
        return self._ebpf

    @property
    def policies(self):
        if self._policies is None:
            from ..scanner.policy_engine import create_policy_engine
            self._policies = create_policy_engine({
                "opa": {
                    "policies_path": str(self.data_dir / "policies"),
                    "data_path": str(self.data_dir / "policy_data"),
                    "bundle_path": str(self.data_dir / "policy_bundles"),
                }
            })
        return self._policies

    @property
    def ai(self):
        if self._ai is None:
            from ..scanner.ai_remediation import create_ai_remediation_engine
            self._ai = create_ai_remediation_engine({"repo_path": str(self.data_dir.parent)})
        return self._ai


_STATES: Dict[str, _State] = {}


def _state(data_dir: Path) -> _State:
    key = str(Path(data_dir).resolve())
    if key not in _STATES:
        _STATES[key] = _State(Path(data_dir))
    return _STATES[key]


def _graph_snapshot(graph) -> Dict[str, Any]:
    try:
        raw = json.loads(graph.export_graph("json") or "{}")
    except Exception:
        return {"nodes": [], "edges": []}
    nodes = []
    for node in raw.get("nodes", []):
        item = dict(node)
        for key in ("properties", "labels"):
            if isinstance(item.get(key), str):
                try:
                    item[key] = json.loads(item[key])
                except Exception:
                    item[key] = [] if key == "labels" else {}
        nodes.append(item)
    edges = []
    for edge in raw.get("edges", []):
        item = dict(edge)
        if isinstance(item.get("properties"), str):
            try:
                item["properties"] = json.loads(item["properties"])
            except Exception:
                item["properties"] = {}
        edges.append(item)
    return {"nodes": nodes, "edges": edges}


def _build_attack_graph(payload: Dict[str, Any]):
    from ..scanner.attack_path import (
        AttackGraph, AttackGraphEdge, AttackGraphNode, EdgeType, NodeType,
    )

    def enum_for(enum_cls, raw, label):
        text = str(raw or "").strip()
        for member in enum_cls:
            if text.lower() in {member.value.lower(), member.name.lower()}:
                return member
        raise HTTPException(status_code=400, detail=f"Unknown {label}: {raw}")

    graph = AttackGraph()
    for node in payload.get("nodes", []) or []:
        graph.add_node(AttackGraphNode(
            node_id=str(node.get("id") or node.get("node_id")),
            node_type=enum_for(NodeType, node.get("type"), "node type"),
            name=str(node.get("name") or node.get("id") or ""),
            properties=dict(node.get("properties") or {}),
            risk_score=float(node.get("risk_score") or 0),
            is_entry_point=bool(node.get("is_entry_point")),
            is_crown_jewel=bool(node.get("is_crown_jewel")),
        ))
    for edge in payload.get("edges", []) or []:
        graph.add_edge(AttackGraphEdge(
            source=str(edge.get("source")),
            target=str(edge.get("target")),
            edge_type=enum_for(EdgeType, edge.get("type"), "edge type"),
            properties=dict(edge.get("properties") or {}),
            mitre_techniques=list(edge.get("mitre_techniques") or []),
        ))
    return graph


def _finding_from_db(conn: sqlite3.Connection, finding_id: int) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        """SELECT f.id, f.rule_id, f.rule_name, f.category, f.severity,
                  f.file_path, f.file_url, f.evidence_redacted, f.risk_score,
                  r.repo_full_name, r.html_url
           FROM findings f LEFT JOIN repositories r ON r.id = f.repository_id
           WHERE f.id = ?""",
        (finding_id,),
    ).fetchone()
    if row is None:
        return None
    data = dict(row)
    return {
        "id": data.get("id"),
        "finding_id": data.get("id"),
        "rule_id": data.get("rule_id"),
        "rule_name": data.get("rule_name"),
        "category": data.get("category"),
        "severity": data.get("severity"),
        "file_path": data.get("file_path"),
        "file_url": data.get("file_url"),
        "evidence": data.get("evidence_redacted"),
        "risk_score": data.get("risk_score"),
        "repository": data.get("repo_full_name"),
        "repo_full_name": data.get("repo_full_name"),
    }


# ---------------------------------------------------------------------------
# Route registration
# ---------------------------------------------------------------------------

def register_enterprise_ext(app, get_db_connection, data_dir=None) -> None:
    data_dir = Path(data_dir or os.getenv("GITSHIELD_DATA_DIR") or "data")

    def state() -> _State:
        return _state(data_dir)

    def conn():
        connection = get_db_connection()
        _ensure_tables(connection)
        return connection

    # ======================= DSPM =====================================
    @app.get("/api/dspm/summary")
    async def dspm_summary(current_user: dict = Depends(require_viewer)):
        return state().dspm.get_summary()

    @app.get("/api/dspm/assets")
    async def dspm_assets(sensitivity: str = Query(""), current_user: dict = Depends(require_viewer)):
        assets = state().dspm.get_all_assets()
        if sensitivity:
            assets = [a for a in assets if str(a.get("sensitivity", "")).lower() == sensitivity.lower()]
        return {"items": assets, "total": len(assets)}

    @app.post("/api/dspm/scan")
    async def dspm_scan(body: dict, current_user: dict = Depends(require_analyst)):
        content = body.get("content")
        if not isinstance(content, str) or not content.strip():
            raise HTTPException(status_code=400, detail="content is required")
        import hashlib
        file_path = str(body.get("file_path") or "inline")
        repo_name = str(body.get("repo_name") or "manual")
        digest = str(body.get("file_hash_sha256") or hashlib.sha256(content.encode("utf-8")).hexdigest())
        asset = state().dspm.scan_content(content, file_path, repo_name, digest, body.get("first_seen"))
        if asset is None:
            return {"status": "ok", "sensitive": False, "asset": None,
                    "message": "No sensitive data pattern matched."}
        state().save_dspm_assets()
        connection = conn()
        try:
            _audit(connection, current_user.get("id", "system"), "dspm_scan", "data_asset",
                   asset.asset_id, {"data_type": asset.data_type, "sensitivity": asset.sensitivity})
        finally:
            connection.close()
        return {"status": "ok", "sensitive": True, "asset": _jsonable(asset)}

    # ======================= Graph ====================================
    @app.get("/api/graph/summary")
    async def graph_summary(current_user: dict = Depends(require_viewer)):
        return state().graph.get_summary()

    @app.get("/api/graph/nodes")
    async def graph_nodes(limit: int = Query(500, ge=1, le=5000), current_user: dict = Depends(require_viewer)):
        snapshot = _graph_snapshot(state().graph)
        return {"nodes": snapshot["nodes"][:limit], "total": len(snapshot["nodes"])}

    @app.get("/api/graph/edges")
    async def graph_edges(limit: int = Query(1000, ge=1, le=10000), current_user: dict = Depends(require_viewer)):
        snapshot = _graph_snapshot(state().graph)
        return {"edges": snapshot["edges"][:limit], "total": len(snapshot["edges"])}

    @app.post("/api/graph/nodes")
    async def graph_upsert_node(body: dict, current_user: dict = Depends(require_analyst)):
        from ..scanner.graph_db import GraphNode, NodeType
        try:
            node_type = NodeType(body.get("type"))
        except Exception:
            raise HTTPException(status_code=400, detail="Unknown node type")
        node_id = str(body.get("id") or "").strip()
        if not node_id:
            raise HTTPException(status_code=400, detail="id is required")
        ok = state().graph.upsert_node(GraphNode(
            id=node_id, type=node_type,
            properties=dict(body.get("properties") or {}),
            labels=list(body.get("labels") or []),
        ))
        if not ok:
            raise HTTPException(status_code=500, detail="Node could not be stored")
        return {"status": "ok", "node_id": node_id}

    @app.post("/api/graph/edges")
    async def graph_upsert_edge(body: dict, current_user: dict = Depends(require_analyst)):
        from ..scanner.graph_db import EdgeType, GraphEdge
        try:
            edge_type = EdgeType(body.get("type"))
        except Exception:
            raise HTTPException(status_code=400, detail="Unknown edge type")
        source, target = str(body.get("source") or ""), str(body.get("target") or "")
        if not source or not target:
            raise HTTPException(status_code=400, detail="source and target are required")
        ok = state().graph.upsert_edge(GraphEdge(
            source=source, target=target, type=edge_type,
            properties=dict(body.get("properties") or {}),
        ))
        if not ok:
            raise HTTPException(status_code=500, detail="Edge could not be stored")
        return {"status": "ok"}

    @app.post("/api/graph/lineage")
    async def graph_add_lineage(body: dict, current_user: dict = Depends(require_analyst)):
        source, target = str(body.get("source") or ""), str(body.get("target") or "")
        if not source or not target:
            raise HTTPException(status_code=400, detail="source and target are required")
        ok = state().graph.add_data_lineage(
            source, target, str(body.get("transformation") or ""), body.get("metadata") or {}
        )
        if not ok:
            raise HTTPException(status_code=500, detail="Lineage edge could not be stored")
        return {"status": "ok", "source": source, "target": target}

    @app.get("/api/graph/lineage/{node_id}")
    async def graph_lineage(node_id: str, direction: str = Query("both"),
                            max_depth: int = Query(10, ge=1, le=50),
                            current_user: dict = Depends(require_viewer)):
        if direction not in {"upstream", "downstream", "both"}:
            raise HTTPException(status_code=400, detail="direction must be upstream, downstream or both")
        return state().graph.get_data_lineage(node_id, direction, max_depth)

    @app.get("/api/graph/impact/{node_id}")
    async def graph_impact(node_id: str, max_depth: int = Query(5, ge=1, le=50),
                           current_user: dict = Depends(require_viewer)):
        return {"node_id": node_id, "impacted": state().graph.get_impact_radius(node_id, max_depth)}

    @app.get("/api/graph/attack-paths")
    async def graph_attack_paths(entry_points: str = Query(""), crown_jewels: str = Query(""),
                                 max_depth: int = Query(6, ge=1, le=20),
                                 current_user: dict = Depends(require_viewer)):
        entries = [x.strip() for x in entry_points.split(",") if x.strip()]
        jewels = [x.strip() for x in crown_jewels.split(",") if x.strip()]
        if not entries or not jewels:
            # The dashboard opens this page without a query. Answer with an empty
            # result and an explanation instead of an error - no path is invented.
            return {
                "paths": [],
                "total": 0,
                "note": ("entry_points and crown_jewels are required for attack-path queries; "
                         "no path was calculated."),
            }
        paths = state().graph.find_attack_paths(entries, jewels, max_depth)
        return {"paths": [_jsonable(p) for p in paths], "total": len(paths)}

    @app.post("/api/graph/import")
    async def graph_import(body: dict, current_user: dict = Depends(require_admin)):
        data = body.get("data")
        if isinstance(data, dict):
            data = json.dumps(data)
        if not isinstance(data, str):
            raise HTTPException(status_code=400, detail="data must be a JSON object or string")
        ok = state().graph.import_graph(data)
        return {"status": "ok" if ok else "error"}

    @app.post("/api/ciem/analyze")
    async def ciem_analyze(body: dict, current_user: dict = Depends(require_viewer)):
        from ..scanner.attack_path import create_ciem_analyzer
        graph = _build_attack_graph(body or {})
        findings = create_ciem_analyzer(graph).analyze_excessive_permissions()
        return {"findings": _jsonable(findings), "total": len(findings),
                "note": "Analysis uses only the graph supplied in this request; no cloud credentials are assumed."}

    @app.post("/api/kspm/analyze")
    async def kspm_analyze(body: dict, current_user: dict = Depends(require_viewer)):
        from ..scanner.attack_path import create_kspm_analyzer
        graph = _build_attack_graph(body or {})
        findings = create_kspm_analyzer(graph).analyze()
        return {"findings": _jsonable(findings), "total": len(findings),
                "note": "Analysis uses only the graph supplied in this request; no cluster credentials are assumed."}

    # ======================= Vector search ============================
    @app.get("/api/vector/collections")
    async def vector_collections(current_user: dict = Depends(require_viewer)):
        db = state().vector
        collections = db.list_collections()
        for collection in collections:
            collection["document_count"] = db.get_collection_stats(collection["name"])["document_count"]
        return {
            "collections": collections,
            "embedding_backend": getattr(db.embedding_provider, "backend", "unknown"),
            "index_backend": "faiss" if getattr(db.index, "use_faiss", False) else "in-memory/sqlite",
            "note": "Without sentence-transformers/OpenAI the embedding backend uses deterministic token hashing; results are lexical, not semantic.",
        }

    @app.post("/api/vector/index")
    async def vector_index(body: dict, current_user: dict = Depends(require_analyst)):
        from ..scanner.vector_db import VectorDocument
        content = body.get("content")
        if not isinstance(content, str) or not content.strip():
            raise HTTPException(status_code=400, detail="content is required")
        doc_id = str(body.get("id") or f"doc_{uuid.uuid4().hex[:12]}")
        collection = str(body.get("collection") or "default")
        db = state().vector
        db.create_collection(collection, body.get("description") or "Created via API")
        ok = db.add_document(VectorDocument(
            id=doc_id, content=content, metadata=dict(body.get("metadata") or {})
        ), collection=collection)
        if not ok:
            raise HTTPException(status_code=500, detail="Document could not be indexed")
        return {"status": "ok", "id": doc_id, "collection": collection}

    @app.post("/api/vector/index-findings")
    async def vector_index_findings(body: dict, current_user: dict = Depends(require_analyst)):
        from ..scanner.vector_db import VectorDocument
        limit = max(1, min(int(body.get("limit") or 100), 500))
        connection = conn()
        try:
            rows = connection.execute(
                """SELECT id, rule_id, rule_name, category, severity, file_path,
                          file_url, evidence_redacted, repository_id
                   FROM findings ORDER BY first_seen_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        finally:
            connection.close()
        db = state().vector
        db.create_collection("findings", "Findings indexed for semantic/lexical search")
        indexed = 0
        for row in rows:
            item = dict(row)
            content = " ".join(str(item.get(k) or "") for k in (
                "rule_id", "rule_name", "category", "severity", "file_path", "evidence_redacted"
            ))
            if db.add_document(VectorDocument(
                id=f"finding:{item['id']}", content=content,
                metadata={k: item.get(k) for k in ("id", "rule_id", "rule_name", "category", "severity", "file_path")},
            ), collection="findings"):
                indexed += 1
        return {"status": "ok", "indexed": indexed, "requested": len(rows)}

    @app.post("/api/vector/search")
    async def vector_search(body: dict, current_user: dict = Depends(require_viewer)):
        query = body.get("query")
        if not isinstance(query, str) or not query.strip():
            raise HTTPException(status_code=400, detail="query is required")
        k = max(1, min(int(body.get("k") or 10), 50))
        results = state().vector.search(
            query, k=k, collection=body.get("collection") or None,
            filter_metadata=body.get("filter_metadata") or None,
        )
        return {
            "query": query,
            "results": [
                {
                    "id": r.document.id,
                    "content": r.document.content,
                    "metadata": r.document.metadata,
                    "score": round(float(r.score), 6),
                    "distance": round(float(r.distance), 6),
                }
                for r in results
            ],
            "total": len(results),
        }

    # ======================= UEBA / streaming =========================
    @app.post("/api/ueba/events")
    async def ueba_ingest(body: dict, current_user: dict = Depends(require_analyst)):
        from ..scanner.stream_processor import EventType, StreamEvent
        raw_events = body.get("events")
        if not isinstance(raw_events, list) or not raw_events:
            raise HTTPException(status_code=400, detail="events must be a non-empty list")
        events = []
        for index, item in enumerate(raw_events[:1000]):
            if not isinstance(item, dict):
                raise HTTPException(status_code=400, detail=f"event {index} must be an object")
            raw_type = str(item.get("event_type") or "api_call").lower()
            try:
                event_type = EventType(raw_type)
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Unknown event_type: {raw_type}")
            metadata = dict(item.get("metadata") or {})
            for key, value in item.items():
                if key not in {"event_id", "event_type", "timestamp", "source", "target",
                               "action", "metadata", "severity", "tenant_id"}:
                    metadata.setdefault(key, value)
            events.append(StreamEvent(
                event_id=str(item.get("event_id") or f"evt_{uuid.uuid4().hex[:12]}"),
                event_type=event_type,
                timestamp=str(item.get("timestamp") or _now()),
                source=str(item.get("source") or item.get("user_id") or "unknown"),
                target=str(item.get("target") or item.get("resource") or ""),
                action=str(item.get("action") or ""),
                metadata=metadata,
                severity=str(item.get("severity") or "info"),
                tenant_id=str(item.get("tenant_id") or "default"),
            ))
        processor = state().stream
        processor.process_events(events)
        return {
            "status": "ok",
            "ingested": len(events),
            "alerts": [_jsonable(a) for a in processor.get_alerts(limit=50)],
            "anomalies": processor.get_anomalous_users(threshold=float(body.get("threshold") or 3.0)),
        }

    @app.get("/api/ueba/baselines")
    async def ueba_baselines(limit: int = Query(100, ge=1, le=1000),
                             current_user: dict = Depends(require_viewer)):
        processor = state().stream
        items = []
        for user_id, baseline in list(processor.user_baselines.items())[:limit]:
            items.append({
                "user_id": user_id,
                "anomaly_score": baseline.get_anomaly_score(),
                "details": baseline.get_anomaly_details(),
                "created_at": baseline.created_at.isoformat() if getattr(baseline, "created_at", None) else None,
                "last_activity": baseline.last_activity.isoformat() if getattr(baseline, "last_activity", None) else None,
            })
        return {"baselines": items, "total": len(processor.user_baselines)}

    @app.get("/api/ueba/anomalies")
    async def ueba_anomalies(threshold: float = Query(3.0),
                             current_user: dict = Depends(require_viewer)):
        anomalies = state().stream.get_anomalous_users(threshold)
        return {"anomalies": anomalies, "total": len(anomalies), "threshold": threshold}

    @app.get("/api/ueba/alerts")
    async def ueba_alerts(limit: int = Query(100, ge=1, le=500),
                          current_user: dict = Depends(require_viewer)):
        alerts = state().stream.get_alerts(limit=limit)
        return {"alerts": [_jsonable(a) for a in alerts], "total": len(alerts)}

    @app.get("/api/ueba/stats")
    async def ueba_stats(current_user: dict = Depends(require_viewer)):
        processor = state().stream
        return {
            "rules": [
                {"rule_id": r.rule_id, "name": r.name, "severity": r.severity,
                 "enabled": r.enabled, "min_occurrences": r.min_occurrences}
                for r in processor.rules.values()
            ],
            "windows": list(processor.windows.keys()),
            "baselines": len(processor.user_baselines),
            "alerts": len(processor.alerts),
            "running": bool(processor._running),
            "mode": "synchronous processing endpoint (no background worker required)",
        }

    # ======================= eBPF =====================================
    @app.get("/api/ebpf/status")
    async def ebpf_status(current_user: dict = Depends(require_viewer)):
        manager = state().ebpf
        return {
            "available": manager.is_available(),
            "mode": manager.mode,
            "running": bool(manager._running),
            "simulation_supported": True,
            "stats": manager.get_stats(),
            "note": "Real kernel eBPF loading (libbpf/bcc) is not implemented in this build. Simulation produces clearly labelled synthetic events only when explicitly requested.",
        }

    @app.post("/api/ebpf/start")
    async def ebpf_start(body: dict | None = None, current_user: dict = Depends(require_analyst)):
        body = body or {}
        simulate = bool(body.get("simulate", False))
        manager = state().ebpf
        started = manager.start(simulate=simulate)
        if not started:
            raise HTTPException(status_code=503, detail=(
                "Real eBPF instrumentation is unavailable in this build. "
                "Retry with {\"simulate\": true} for labelled synthetic telemetry."
            ))
        return {"status": "ok", "mode": manager.mode, "simulation": manager.mode == "simulation"}

    @app.post("/api/ebpf/stop")
    async def ebpf_stop(current_user: dict = Depends(require_analyst)):
        state().ebpf.stop()
        return {"status": "ok", "mode": state().ebpf.mode}

    @app.get("/api/ebpf/events")
    async def ebpf_events(limit: int = Query(50, ge=1, le=500),
                          current_user: dict = Depends(require_viewer)):
        manager = state().ebpf
        events = manager.get_recent_events(limit=limit)
        return {"events": events, "total": len(events), "simulated": manager.mode == "simulation"}

    # ======================= Policy engine ============================
    @app.get("/api/policies")
    async def list_policies(current_user: dict = Depends(require_viewer)):
        engine = state().policies
        opa_available = bool(getattr(engine.opa, "_cli_available", False) or engine.opa.use_server)
        rules = []
        for rule in engine.list_policies():
            rules.append({
                "rule_id": rule.rule_id, "name": rule.name, "description": rule.description,
                "scope": rule.scope.value, "decision": rule.decision.value,
                "severity": rule.severity, "enabled": rule.enabled, "version": rule.version,
                "natural_language": rule.natural_language, "updated_at": rule.updated_at,
            })
        return {
            "policies": rules,
            "total": len(rules),
            "engine": "opa" if opa_available else "local-rego-subset",
            "opa_available": opa_available,
            "note": "When OPA is absent, a documented Rego subset is evaluated locally; unsupported policies return review instead of a silent allow/deny.",
        }

    @app.get("/api/policies/{rule_id}")
    async def get_policy(rule_id: str, current_user: dict = Depends(require_viewer)):
        rule = state().policies.get_policy(rule_id)
        if rule is None:
            raise HTTPException(status_code=404, detail="Policy not found")
        return _jsonable(rule)

    @app.post("/api/policies")
    async def add_policy(body: dict, current_user: dict = Depends(require_analyst)):
        from ..scanner.policy_engine import PolicyDecision, PolicyRule, PolicyScope
        rego = body.get("rego")
        if not isinstance(rego, str) or not rego.strip():
            raise HTTPException(status_code=400, detail="rego is required")
        rule_id = str(body.get("rule_id") or f"policy_{uuid.uuid4().hex[:10]}")
        try:
            decision = PolicyDecision(str(body.get("decision") or "deny").lower())
            scope = PolicyScope(str(body.get("scope") or "global").lower())
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid decision or scope")
        rule = PolicyRule(
            rule_id=rule_id, name=str(body.get("name") or rule_id),
            description=str(body.get("description") or ""), scope=scope,
            decision=decision, severity=str(body.get("severity") or "medium"),
            rego=rego, natural_language=str(body.get("natural_language") or ""),
            metadata=dict(body.get("metadata") or {}),
        )
        if not state().policies.add_policy(rule, body.get("tenant_id")):
            raise HTTPException(status_code=400, detail="Policy could not be saved")
        connection = conn()
        try:
            _audit(connection, current_user.get("id", "system"), "policy_created", "policy", rule_id,
                   {"decision": decision.value, "scope": scope.value})
        finally:
            connection.close()
        return {"status": "ok", "policy": _jsonable(rule)}

    @app.post("/api/policies/from-text")
    async def policy_from_text(body: dict, current_user: dict = Depends(require_analyst)):
        text = body.get("text")
        if not isinstance(text, str) or not text.strip():
            raise HTTPException(status_code=400, detail="text is required")
        context = dict(body.get("context") or {})
        for key in ("rule_id", "name", "severity", "scope", "scope_id"):
            if body.get(key) is not None:
                context[key] = body[key]
        engine = state().policies
        try:
            rule = engine.create_policy_from_text(text, context)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Could not parse policy text: {exc}")
        if not engine.add_policy(rule, body.get("tenant_id")):
            raise HTTPException(status_code=400, detail="Policy could not be saved")
        return {"status": "ok", "policy": _jsonable(rule)}

    @app.post("/api/policies/evaluate")
    async def policy_evaluate(body: dict, current_user: dict = Depends(require_analyst)):
        input_data = body.get("input")
        if not isinstance(input_data, dict):
            raise HTTPException(status_code=400, detail="input object is required")
        engine = state().policies
        rule_id = body.get("rule_id")
        try:
            results = [engine.evaluate(rule_id, input_data)] if rule_id else engine.evaluate_all(input_data)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Policy evaluation failed: {exc}")
        return {"status": "ok", "results": [_jsonable(r) for r in results], "total": len(results)}

    @app.post("/api/policies/test")
    async def policy_test(body: dict, current_user: dict = Depends(require_analyst)):
        from ..scanner.rego_local import evaluate_rego, summarize_decision
        rule_id = body.get("rule_id")
        rule = state().policies.get_policy(rule_id) if rule_id else None
        rego = body.get("rego") or (rule.rego if rule else "")
        if not isinstance(rego, str) or not rego.strip():
            raise HTTPException(status_code=400, detail="rule_id or rego is required")
        cases = body.get("test_cases")
        if not isinstance(cases, list) or not cases:
            raise HTTPException(status_code=400, detail="test_cases must be a non-empty list")
        results = []
        passed = 0
        for case in cases[:100]:
            input_data = case.get("input") if isinstance(case, dict) else None
            if not isinstance(input_data, dict):
                results.append({"input": input_data, "passed": False,
                                "error": "each test case needs an input object"})
                continue
            evaluation = evaluate_rego(rego, input_data)
            decision, messages, details = summarize_decision(evaluation)
            expected = str(case.get("expected_decision") or case.get("expected") or "").lower() or None
            ok = bool(evaluation.get("evaluated")) and (expected is None or decision == expected)
            passed += 1 if ok else 0
            results.append({"input": input_data, "decision": decision, "messages": messages,
                            "passed": ok, "expected": expected, "details": details})
        return {"status": "ok", "engine": "local-rego-subset",
                "opa_available": bool(getattr(state().policies.opa, "_cli_available", False)),
                "passed": passed, "total": len(results), "results": results}

    @app.post("/api/policies/import")
    async def policy_import(body: dict, current_user: dict = Depends(require_analyst)):
        payload = body.get("policy")
        if isinstance(payload, dict):
            payload = json.dumps(payload)
        if not isinstance(payload, str):
            raise HTTPException(status_code=400, detail="policy must be a JSON object or string")
        if not state().policies.import_policy(payload):
            raise HTTPException(status_code=400, detail="Policy could not be imported")
        return {"status": "ok"}

    @app.get("/api/policies/{rule_id}/export")
    async def policy_export(rule_id: str, current_user: dict = Depends(require_viewer)):
        exported = state().policies.export_policy(rule_id)
        if not exported:
            raise HTTPException(status_code=404, detail="Policy not found")
        return Response(content=exported, media_type="application/json")

    @app.delete("/api/policies/{rule_id}")
    async def policy_delete(rule_id: str, current_user: dict = Depends(require_admin)):
        # Defense-in-depth for C10: the in-memory lookup below already restricts
        # deletion to known policies, but a traversal-shaped id must never reach
        # the unlink() path at all (URL-encoded backslashes on Windows).
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", rule_id or ""):
            raise HTTPException(status_code=400, detail="unsafe rule_id")
        engine = state().policies
        if engine.get_policy(rule_id) is None:
            raise HTTPException(status_code=404, detail="Policy not found")
        engine.policies.pop(rule_id, None)
        engine.policy_versions.pop(rule_id, None)
        for suffix in (".rego", ".meta.json"):
            path = engine.opa.policies_path / f"{rule_id}{suffix}"
            if path.exists():
                path.unlink()
        return {"status": "ok", "rule_id": rule_id}

    # ======================= AI remediation ===========================
    @app.get("/api/ai-remediation/status")
    async def ai_status(current_user: dict = Depends(require_viewer)):
        return {
            "mode": "advisory",
            "execution_available": False,
            "auto_merge": False,
            "pull_request_creation": False,
            "note": "Plans are generated for human review. Automated file changes, tests and pull requests are not implemented and execution fails honestly.",
        }

    @app.post("/api/ai-remediation/plan")
    async def ai_plan(body: dict, current_user: dict = Depends(require_analyst)):
        finding = body.get("finding")
        if not finding and body.get("finding_id") is not None:
            connection = conn()
            try:
                finding = _finding_from_db(connection, int(body["finding_id"]))
            finally:
                connection.close()
            if finding is None:
                raise HTTPException(status_code=404, detail="Finding not found")
        if not isinstance(finding, dict):
            raise HTTPException(status_code=400, detail="finding object or finding_id is required")
        plan = state().ai.analyze_finding(finding)
        if plan is None:
            raise HTTPException(status_code=422, detail=(
                "No remediation generator handles this finding. "
                "Supported categories include secrets, dependencies, IaC, code and configuration."
            ))
        return {"status": "ok", "plan": _jsonable(plan),
                "note": "Advisory plan only; no repository files were modified."}

    @app.get("/api/ai-remediation/plans")
    async def ai_plans(current_user: dict = Depends(require_viewer)):
        plans = [_jsonable(p) for p in state().ai.plans.values()]
        return {"plans": plans, "total": len(plans)}

    @app.get("/api/ai-remediation/plans/{plan_id}")
    async def ai_plan_detail(plan_id: str, current_user: dict = Depends(require_viewer)):
        plan = state().ai.get_plan(plan_id)
        if plan is None:
            raise HTTPException(status_code=404, detail="Plan not found")
        return _jsonable(plan)

    @app.post("/api/ai-remediation/actions")
    async def ai_create_action(body: dict, current_user: dict = Depends(require_analyst)):
        plan_id = body.get("plan_id")
        if not plan_id:
            raise HTTPException(status_code=400, detail="plan_id is required")
        try:
            action = state().ai.create_remediation_action(plan_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        return {"status": "ok", "action": _jsonable(action)}

    @app.get("/api/ai-remediation/actions")
    async def ai_actions(current_user: dict = Depends(require_viewer)):
        actions = [_jsonable(a) for a in state().ai.list_actions()]
        return {"actions": actions, "total": len(actions)}

    @app.post("/api/ai-remediation/actions/{action_id}/execute")
    async def ai_execute(action_id: str, current_user: dict = Depends(require_admin)):
        try:
            action = state().ai.execute_remediation(action_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        return {"status": action.status.value, "action": _jsonable(action),
                "message": action.error_message or "No automated changes were made."}

    @app.post("/api/ai-remediation/actions/{action_id}/rollback")
    async def ai_rollback(action_id: str, current_user: dict = Depends(require_admin)):
        engine = state().ai
        if action_id not in engine.actions:
            raise HTTPException(status_code=404, detail="Action not found")
        ok = engine.rollback(action_id)
        if not ok:
            return {"status": "no_changes",
                    "action_id": action_id,
                    "note": "No automated file changes were applied by this action, so there is nothing to revert."}
        return {"status": "rolled_back", "action_id": action_id}

    # ======================= GitHub App ===============================
    @app.get("/api/github-app/status")
    async def github_app_status(current_user: dict = Depends(require_viewer)):
        app_id = os.getenv("GITHUB_APP_ID", "").strip()
        key_inline = os.getenv("GITHUB_APP_PRIVATE_KEY", "").strip()
        key_path = os.getenv("GITHUB_APP_PRIVATE_KEY_PATH", "").strip()
        installation_id = os.getenv("GITHUB_APP_INSTALLATION_ID", "").strip()
        try:
            import jwt  # noqa: F401
            jwt_available = True
        except ImportError:
            jwt_available = False
        return {
            "configured": bool(app_id and (key_inline or key_path)),
            "app_id": app_id or None,
            "installation_id": installation_id or None,
            "private_key_source": "inline" if key_inline else ("file" if key_path else None),
            "jwt_available": jwt_available,
            "pat_fallback_configured": bool(os.getenv("GITHUB_TOKEN", "").strip()),
            "note": "GitHub App mode requires GITHUB_APP_ID and a private key. Installation listing calls GitHub only when requested.",
        }

    @app.post("/api/github-app/installations")
    async def github_app_installations(current_user: dict = Depends(require_analyst)):
        app_id = os.getenv("GITHUB_APP_ID", "").strip()
        key_inline = os.getenv("GITHUB_APP_PRIVATE_KEY", "").strip()
        key_path = os.getenv("GITHUB_APP_PRIVATE_KEY_PATH", "").strip()
        if not app_id or not (key_inline or key_path):
            raise HTTPException(status_code=400, detail="GitHub App is not configured")
        try:
            from ..scanner.github_app import GitHubAppClient, load_private_key
            key = key_inline.replace("\\n", "\n") if key_inline else load_private_key(key_path)
            client = GitHubAppClient(app_id, key, os.getenv("GITHUB_APP_INSTALLATION_ID") or None)
            result = client.list_installations()
            return {"status": "ok", "installations": result}
        except ImportError as exc:
            raise HTTPException(status_code=503, detail=f"GitHub App dependency unavailable: {exc}")
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"GitHub App request failed: {exc}")

    # ======================= PagerDuty ================================
    def pagerduty_config():
        routing_key = os.getenv("PAGERDUTY_ROUTING_KEY", "").strip()
        api_token = os.getenv("PAGERDUTY_API_TOKEN", "").strip()
        service_id = os.getenv("PAGERDUTY_SERVICE_ID", "").strip()
        return routing_key, api_token, service_id

    @app.get("/api/pagerduty/status")
    async def pagerduty_status(current_user: dict = Depends(require_viewer)):
        routing_key, api_token, service_id = pagerduty_config()
        return {
            "configured": bool(routing_key or (api_token and service_id)),
            "events_api": bool(routing_key),
            "rest_api": bool(api_token and service_id),
            "mode": "events_v2" if routing_key else ("rest_v2" if api_token and service_id else "not_configured"),
            "note": "Events API v2 uses PAGERDUTY_ROUTING_KEY. REST mode requires PAGERDUTY_API_TOKEN and PAGERDUTY_SERVICE_ID.",
        }

    @app.post("/api/pagerduty/test")
    async def pagerduty_test(current_user: dict = Depends(require_analyst)):
        routing_key, _, _ = pagerduty_config()
        if not routing_key:
            return {"status": "not_configured", "message": "PAGERDUTY_ROUTING_KEY is not configured"}
        import requests
        payload = {
            "routing_key": routing_key,
            "event_action": "trigger",
            "dedup_key": f"gitshield-test-{current_user.get('id', 'system')}",
            "payload": {
                "summary": "GitShield PagerDuty integration test",
                "source": "gitshield",
                "severity": "info",
                "timestamp": _now(),
                "custom_details": {"actor": current_user.get("id"), "event": "integration_test"},
            },
        }
        try:
            response = requests.post("https://events.pagerduty.com/v2/enqueue", json=payload, timeout=8)
            return {"status": "sent" if response.ok else "failed", "http_status": response.status_code}
        except requests.RequestException as exc:
            return {"status": "failed", "error": str(exc)}

    @app.post("/api/pagerduty/trigger")
    async def pagerduty_trigger(body: dict, current_user: dict = Depends(require_analyst)):
        routing_key, _, _ = pagerduty_config()
        if not routing_key:
            raise HTTPException(status_code=400, detail="PAGERDUTY_ROUTING_KEY is not configured")
        summary = str(body.get("summary") or "GitShield security alert")
        severity = str(body.get("severity") or "warning").lower()
        if severity not in {"critical", "error", "warning", "info"}:
            raise HTTPException(status_code=400, detail="severity must be critical, error, warning or info")
        import requests
        payload = {
            "routing_key": routing_key,
            "event_action": "trigger",
            "dedup_key": str(body.get("dedup_key") or f"gitshield-{uuid.uuid4().hex[:12]}"),
            "payload": {
                "summary": summary[:1024],
                "source": str(body.get("source") or "gitshield"),
                "severity": severity,
                "timestamp": _now(),
                "custom_details": dict(body.get("custom_details") or {}),
            },
        }
        try:
            response = requests.post("https://events.pagerduty.com/v2/enqueue", json=payload, timeout=8)
            return {"status": "sent" if response.ok else "failed", "http_status": response.status_code,
                    "dedup_key": payload["dedup_key"]}
        except requests.RequestException as exc:
            raise HTTPException(status_code=502, detail=f"PagerDuty request failed: {exc}")

    # ======================= GraphQL status ===========================
    def graphql_available() -> bool:
        try:
            import importlib.util
            return importlib.util.find_spec("graphql") is not None
        except Exception:
            return False

    @app.get("/api/graphql/status")
    async def graphql_status(current_user: dict = Depends(require_viewer)):
        available = graphql_available()
        return {
            "available": available,
            "endpoint": "/graphql",
            "schema": False,
            "note": ("graphql-core is installed but no schema is registered yet." if available
                     else "GraphQL is not enabled: graphql-core is not installed and no schema is registered."),
        }

    @app.post("/graphql")
    @app.post("/api/graphql")
    async def graphql_endpoint(body: dict | None = None,
                               current_user: dict = Depends(require_analyst)):
        raise HTTPException(status_code=501, detail=(
            "GraphQL API is not implemented in this build. Use the REST endpoints listed in /api/features."
        ))

    # ======================= Compliance frameworks ====================
    @app.get("/api/compliance/frameworks")
    async def compliance_frameworks(current_user: dict = Depends(require_viewer)):
        from ..scanner.compliance_automation import (
            ControlStatus, FrameworkLibrary, create_compliance_engine,
        )
        controls = FrameworkLibrary.get_all_controls()
        items = []
        for framework, framework_controls in controls.items():
            items.append({
                "framework": framework.value,
                "name": framework.name.replace("_", " ").title(),
                "controls": len(framework_controls),
                "categories": sorted({c.category for c in framework_controls}),
            })

        # Per-framework posture rows (used by the IRM compliance page). The
        # status comes from the local compliance automation checks, so
        # controls without a configured check stay "not_assessed".
        posture = []
        try:
            engine = create_compliance_engine()
            engine.assess_all_controls()
            assessments = list(engine.assessments.values())
            for framework, framework_controls in controls.items():
                control_ids = {control.control_id for control in framework_controls}
                scoped = [a for a in assessments if a.control_id in control_ids]
                passed = len([a for a in scoped if a.status == ControlStatus.COMPLIANT])
                partial = len([a for a in scoped if a.status == ControlStatus.PARTIAL])
                failed = len([a for a in scoped if a.status == ControlStatus.NON_COMPLIANT])
                not_assessed = len([a for a in scoped if a.status == ControlStatus.NOT_ASSESSED])
                score = round(sum(a.score for a in scoped) / len(scoped), 1) if scoped else 0
                last_assessed = max((a.assessed_at for a in scoped), default="")
                posture.append({
                    "id": framework.value,
                    "name": framework.name.replace("_", " ").upper(),
                    "version": "current",
                    "status": "compliant" if failed == 0 and partial == 0 and not_assessed == 0 else (
                        "partial" if failed == 0 else "non_compliant"
                    ),
                    "score": score,
                    "controls_passed": passed,
                    "controls_failed": failed + partial,
                    "controls_partial": partial,
                    "controls_not_assessed": not_assessed,
                    "last_assessed": last_assessed or None,
                })
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Compliance posture unavailable: %s", exc)
            posture = []

        return {
            "frameworks": items,
            "data": posture,
            "total": len(items),
            "note": "NIST CSF, NIST 800-53, FedRAMP, CMMC and CIS control sets are mapped from core control practices; evidence still depends on configured checks.",
        }

    @app.get("/api/enterprise/scans")
    async def enterprise_scans(limit: int = Query(20, ge=1, le=200),
                               current_user: dict = Depends(require_viewer)):
        connection = conn()
        try:
            rows = connection.execute(
                "SELECT * FROM enterprise_scans ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        finally:
            connection.close()
        items = []
        for row in rows:
            item = dict(row)
            try:
                item["summary"] = json.loads(item.pop("summary_json", None) or "{}")
            except Exception:
                item["summary"] = {}
            try:
                item["errors"] = json.loads(item.pop("errors_json", None) or "[]")
            except Exception:
                item["errors"] = []
            items.append(item)
        return {"items": items, "total": len(items)}

    @app.get("/api/enterprise/status")
    async def enterprise_ext_status(current_user: dict = Depends(require_viewer)):
        return {
            "dspm": {"available": True, "assets": len(state().dspm.get_all_assets())},
            "graph": state().graph.get_summary(),
            "vector": {"collections": len(state().vector.list_collections()),
                       "embedding_backend": getattr(state().vector.embedding_provider, "backend", "unknown")},
            "ueba": {"baselines": len(state().stream.user_baselines),
                     "rules": len(state().stream.rules)},
            "ebpf": {"available": state().ebpf.is_available(), "mode": state().ebpf.mode},
            "policies": {"count": len(state().policies.policies),
                         "opa_available": bool(getattr(state().policies.opa, "_cli_available", False))},
            "ai_remediation": {"mode": "advisory", "execution_available": False},
            "github_app": {"configured": bool(os.getenv("GITHUB_APP_ID") and
                                              (os.getenv("GITHUB_APP_PRIVATE_KEY") or os.getenv("GITHUB_APP_PRIVATE_KEY_PATH")))},
            "pagerduty": {"configured": bool(os.getenv("PAGERDUTY_ROUTING_KEY") or
                                             (os.getenv("PAGERDUTY_API_TOKEN") and os.getenv("PAGERDUTY_SERVICE_ID")))},
            "graphql": {"available": graphql_available()},
        }


# Feature checklist entries appended to /api/features.  Status values are
# deliberately honest: "partial" and "not_implemented" are not counted as done.
EXTRA_FEATURES = [
    {"name": "Data Security Posture Management (DSPM) discovery",
     "status": "implemented", "dashboard": True,
     "evidence": ["src/scanner/dspm_discovery.py", "/api/dspm/summary", "/api/dspm/assets", "/api/dspm/scan"],
     "controls": ["sensitivity classification", "compliance tags", "persisted asset inventory"],
     "notes": "Scans supplied content for sensitive data classes and stores the asset inventory."},
    {"name": "Security graph, data lineage and impact analysis",
     "status": "implemented", "dashboard": True,
     "evidence": ["src/scanner/graph_db.py", "/api/graph/summary", "/api/graph/lineage/{node_id}", "/api/graph/impact/{node_id}", "/api/graph/attack-paths"],
     "controls": ["SQLite/Kuzu graph backend", "upstream and downstream traversal", "bounded depth"],
     "notes": "Lineage and impact traversal work without external graph databases."},
    {"name": "CIEM and KSPM analysis",
     "status": "implemented", "dashboard": True,
     "evidence": ["src/scanner/attack_path.py", "/api/ciem/analyze", "/api/kspm/analyze"],
     "controls": ["explicit graph payload", "no implicit cloud credentials", "risk findings"],
     "notes": "Analyzes the graph supplied by the caller; it does not claim live cloud access."},
    {"name": "Vector search for findings",
     "status": "implemented", "dashboard": True,
     "evidence": ["src/scanner/vector_db.py", "/api/vector/collections", "/api/vector/search", "/api/vector/index-findings"],
     "controls": ["deterministic hashed fallback", "collection isolation", "bounded result count"],
     "notes": "Uses sentence-transformers/OpenAI when configured, otherwise deterministic token hashing."},
    {"name": "UEBA streaming baselines and anomaly alerts",
     "status": "implemented", "dashboard": True,
     "evidence": ["src/scanner/stream_processor.py", "/api/ueba/events", "/api/ueba/baselines", "/api/ueba/anomalies", "/api/ueba/alerts"],
     "controls": ["synchronous processing", "default detection rules", "per-user baselines"],
     "notes": "Events can be processed synchronously through the API without starting worker threads."},
    {"name": "eBPF runtime sensors",
     "status": "partial", "dashboard": True,
     "evidence": ["src/scanner/ebpf_sensors.py", "/api/ebpf/status", "/api/ebpf/start", "/api/ebpf/events"],
     "controls": ["honest availability status", "explicit simulation opt-in", "synthetic events labelled"],
     "notes": "Real kernel loading via libbpf/bcc is not implemented; simulation is opt-in and clearly labelled."},
    {"name": "Natural-language policy authoring and local Rego evaluation",
     "status": "implemented", "dashboard": True,
     "evidence": ["src/scanner/policy_engine.py", "src/scanner/rego_local.py", "/api/policies", "/api/policies/from-text", "/api/policies/test"],
     "controls": ["OPA when available", "local Rego subset fallback", "engine labelled in results"],
     "notes": "Unsupported Rego returns review instead of a silent allow or deny."},
    {"name": "AI remediation planning",
     "status": "partial", "dashboard": True,
     "evidence": ["src/scanner/ai_remediation.py", "/api/ai-remediation/status", "/api/ai-remediation/plan"],
     "controls": ["advisory only", "execution fails honestly", "no fake PR URLs"],
     "notes": "Plan generation works; automated file changes, tests and PR creation are not implemented."},
    {"name": "GitHub App authentication",
     "status": "implemented", "dashboard": True,
     "evidence": ["src/scanner/github_app.py", "/api/github-app/status", "/api/github-app/installations"],
     "controls": ["credential-gated", "JWT availability reported", "PAT fallback status"],
     "notes": "Requires GITHUB_APP_ID and a private key; installation listing calls GitHub only on request."},
    {"name": "PagerDuty alerting",
     "status": "implemented", "dashboard": True,
     "evidence": ["/api/pagerduty/status", "/api/pagerduty/test", "/api/pagerduty/trigger", "src/scanner/notifier.py"],
     "controls": ["Events API v2", "credential-gated", "audit-friendly dedup keys"],
     "notes": "Uses PAGERDUTY_ROUTING_KEY; test and trigger return honest not_configured/failed states."},
    {"name": "GraphQL API",
     "status": "not_implemented", "dashboard": True,
     "evidence": ["/api/graphql/status", "/graphql"],
     "controls": ["status endpoint", "explicit 501 response"],
     "notes": "graphql-core is not installed and no schema is registered; REST is the supported API."},
    {"name": "FedRAMP, CMMC and NIST SP 800-171 frameworks",
     "status": "partial", "dashboard": True,
     "evidence": ["src/scanner/compliance_automation.py", "/api/compliance/frameworks", "/api/compliance-report/{framework}"],
     "controls": ["framework library", "control counts", "evidence still check-dependent"],
     "notes": "Control mappings are present; automated evidence coverage depends on configured checks."},
]
