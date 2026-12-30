"""
Enterprise API Endpoints for GitShield Dashboard.
Provides REST API for Custom Rules, Secret Scanning, Git History, Staged Files, 
Compliance Reporting, Download Tracking, Leak Attribution, and Enterprise Secrets.
"""

import os
import json
import logging
import uuid
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Any, Optional
from pathlib import Path

from fastapi import APIRouter, HTTPException, Depends, Query, Body, File, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

# Import the detection engine components
import sys
sys.path.insert(0, str(Path(__file__).parent.parent.parent / "security-audit-service" / "src"))

try:
    from security_audit.detection.custom_rules import (
        CustomRuleEngine, CustomRule, RuleStatus, RuleSeverity,
        TriggerType, RuleAction, RULE_TEMPLATES
    )
    from security_audit.detection.patterns import (
        BUILTIN_PATTERNS, SecretPattern, PatternCategory, PatternSeverity, PatternManager
    )
    from security_audit.detection.ml_detector import (
        EnhancedDetectionEngine, GitHistoryAnalyzer, StagedFileAnalyzer, MLDetector
    )
    DETECTION_AVAILABLE = True
except ImportError as e:
    logging.warning(f"Detection engine not fully available: {e}")
    DETECTION_AVAILABLE = False
    # Audit 2026-12-30: the detection names below are referenced by
    # module-level annotations that Python <=3.13 evaluates EAGERLY.
    # Leaving them undefined turned a missing optional dependency into a
    # NameError that killed the entire dashboard import (28 test errors on
    # the first Linux CI run). Stub them so the app degrades honestly
    # instead: DETECTION_AVAILABLE=False -> endpoints answer 503.
    CustomRuleEngine = None
    CustomRule = None
    RuleStatus = None
    RuleSeverity = None
    TriggerType = None
    RuleAction = None
    RULE_TEMPLATES = None
    BUILTIN_PATTERNS = None
    SecretPattern = None
    PatternCategory = None
    PatternSeverity = None
    PatternManager = None
    EnhancedDetectionEngine = None
    GitHistoryAnalyzer = None
    StagedFileAnalyzer = None
    MLDetector = None

from .auth import require_admin, require_analyst, require_viewer

logger = logging.getLogger(__name__)

# Create router
router = APIRouter(prefix="/api", tags=["enterprise"])

# Global engines (initialized on first use)
_custom_rules_engine: Optional[CustomRuleEngine] = None
_enhanced_engine: Optional[EnhancedDetectionEngine] = None
_git_analyzer: Optional[GitHistoryAnalyzer] = None
_staged_analyzer: Optional[StagedFileAnalyzer] = None


# --- Filesystem/network confinement (2026-12-26 security audit C4/H14) -----
# These endpoints accept repo paths and file ids from request bodies/query
# strings. Without containment they walked/read/wrote ANY server path
# (point at ~/.ssh or .env and matched_content returned raw secrets).
from ..scanner.path_guard import (  # noqa: E402
    PathGuardError,
    confine_path,
    safe_component,
    scan_root,
)


def _confined_repo(raw: str) -> Path:
    """Resolve a caller-supplied repo path inside the configured scan root."""
    try:
        return confine_path(raw, scan_root(), must_exist=True, must_be_dir=True)
    except PathGuardError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _safe_id(raw: str) -> str:
    """Validate a single-component id (report_id / tracking_id) used in paths."""
    try:
        return safe_component(raw)
    except PathGuardError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def get_custom_rules_engine() -> CustomRuleEngine:
    """Get or create the custom rules engine."""
    global _custom_rules_engine
    if _custom_rules_engine is None:
        storage_path = os.getenv("CUSTOM_RULES_STORAGE", "./data/custom_rules.json")
        _custom_rules_engine = CustomRuleEngine(storage_path)
    return _custom_rules_engine


def get_enhanced_engine(repo_path: Optional[str] = None) -> EnhancedDetectionEngine:
    """Get or create the enhanced detection engine."""
    global _enhanced_engine
    if _enhanced_engine is None:
        config = {}
        if repo_path:
            config['repo_path'] = repo_path
        _enhanced_engine = EnhancedDetectionEngine(config)
    return _enhanced_engine


def get_git_analyzer(repo_path: str) -> GitHistoryAnalyzer:
    """Get or create the git analyzer."""
    global _git_analyzer
    if _git_analyzer is None or _git_analyzer.repo_path != repo_path:
        _git_analyzer = GitHistoryAnalyzer(repo_path)
    return _git_analyzer


def get_staged_analyzer(repo_path: str) -> StagedFileAnalyzer:
    """Get or create the staged file analyzer."""
    global _staged_analyzer
    if _staged_analyzer is None or _staged_analyzer.repo_path != repo_path:
        _staged_analyzer = StagedFileAnalyzer(repo_path)
    return _staged_analyzer


# ============================================================
# PYDANTIC MODELS
# ============================================================

class CustomRuleCreate(BaseModel):
    name: str
    description: str = ""
    status: str = "draft"
    severity: str = "medium"
    severity_score: int = 50
    trigger_type: str = "pattern_match"
    pattern: str = ""
    pattern_flags: int = 0
    threshold_config: Dict[str, Any] = {}
    conditions: List[Dict[str, Any]] = []
    actions: List[Dict[str, Any]] = []
    tags: List[str] = []
    metadata: Dict[str, Any] = {}
    is_enabled: bool = True


class CustomRuleUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    severity_score: Optional[int] = None
    trigger_type: Optional[str] = None
    pattern: Optional[str] = None
    pattern_flags: Optional[int] = None
    threshold_config: Optional[Dict[str, Any]] = None
    conditions: Optional[List[Dict[str, Any]]] = None
    actions: Optional[List[Dict[str, Any]]] = None
    tags: Optional[List[str]] = None
    metadata: Optional[Dict[str, Any]] = None
    is_enabled: Optional[bool] = None


class SecretScanRequest(BaseModel):
    content: str
    file_path: Optional[str] = None
    file_extension: Optional[str] = None
    categories: Optional[List[str]] = None
    min_severity: str = "low"
    include_entropy: bool = True
    include_ml: bool = True


class GitHistoryRequest(BaseModel):
    repo_path: str
    since: Optional[str] = None
    until: Optional[str] = None
    authors: Optional[List[str]] = None
    max_commits: int = 1000
    include_diffs: bool = True
    file_patterns: Optional[List[str]] = None


class StagedFilesRequest(BaseModel):
    repo_path: str
    staged_only: bool = True
    include_untracked: bool = False
    file_patterns: Optional[List[str]] = None


class ComplianceReportRequest(BaseModel):
    framework: str = "gdpr"
    # Optional: empty defaults to the trailing 90 days (the generation
    # endpoint computes it) - requiring them caused 422s for simple calls.
    period_start: str = ""
    period_end: str = ""
    include_evidence: bool = True
    format: str = "json"


class DownloadTrackingRequest(BaseModel):
    repo_url: str
    honeytoken: Optional[str] = None
    track_anonymous: bool = True
    alert_on_download: bool = True


class LeakAttributionRequest(BaseModel):
    file_path: str
    content_hash: Optional[str] = None
    repo_url: Optional[str] = None
    since: Optional[str] = None
    analyze_contributors: bool = True
    analyze_commits: bool = True


class EnterpriseSecretsRequest(BaseModel):
    repo_path: str
    scan_type: str = "full"
    categories: Optional[List[str]] = None
    min_confidence: float = 0.7
    include_context: bool = True


# ============================================================
# CUSTOM RULES ENDPOINTS
# ============================================================

@router.get("/custom-rules")
async def list_custom_rules(
    status: Optional[str] = Query(None, description="Filter by status"),
    current_user: dict = Depends(require_analyst)
):
    """List all custom rules."""
    try:
        engine = get_custom_rules_engine()
        rule_status = RuleStatus(status) if status else None
        rules = engine.get_all_rules(rule_status)

        return {
            "rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "description": r.description,
                    "status": r.status.value,
                    "severity": r.severity.value,
                    "severity_score": r.severity_score,
                    "trigger_type": r.trigger_type.value,
                    "pattern": r.pattern,
                    "pattern_flags": r.pattern_flags,
                    "threshold_config": r.threshold_config,
                    "conditions": r.conditions,
                    "actions": r.actions,
                    "tags": r.tags,
                    "created_by": r.created_by,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "updated_at": r.updated_at.isoformat() if r.updated_at else None,
                    "metadata": r.metadata,
                    "is_enabled": r.is_enabled,
                    "version": r.version,
                }
                for r in rules
            ],
            "total": len(rules)
        }
    except Exception as e:
        logger.error(f"Failed to list custom rules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/custom-rules/templates")
async def get_rule_templates(current_user: dict = Depends(require_analyst)):
    """Get available rule templates."""
    return {
        "templates": RULE_TEMPLATES
    }


@router.get("/custom-rules/stats")
async def get_custom_rules_stats(current_user: dict = Depends(require_analyst)):
    """Get custom rules statistics."""
    try:
        engine = get_custom_rules_engine()
        stats = engine.get_statistics()
        return stats
    except Exception as e:
        logger.error(f"Failed to get custom rules stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/custom-rules/{rule_id}")
async def get_custom_rule(
    rule_id: str,
    current_user: dict = Depends(require_analyst)
):
    """Get a specific custom rule."""
    try:
        engine = get_custom_rules_engine()
        rule = engine.get_rule(rule_id)
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")

        return {
            "id": rule.id,
            "name": rule.name,
            "description": rule.description,
            "status": rule.status.value,
            "severity": rule.severity.value,
            "severity_score": rule.severity_score,
            "trigger_type": rule.trigger_type.value,
            "pattern": rule.pattern,
            "pattern_flags": rule.pattern_flags,
            "threshold_config": rule.threshold_config,
            "conditions": rule.conditions,
            "actions": rule.actions,
            "tags": rule.tags,
            "created_by": rule.created_by,
            "created_at": rule.created_at.isoformat() if rule.created_at else None,
            "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
            "metadata": rule.metadata,
            "is_enabled": rule.is_enabled,
            "version": rule.version,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get custom rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/custom-rules")
async def create_custom_rule(
    rule_data: CustomRuleCreate,
    current_user: dict = Depends(require_admin)
):
    """Create a new custom rule."""
    try:
        engine = get_custom_rules_engine()

        rule_dict = rule_data.dict()
        rule_dict["created_by"] = current_user.get("id", "unknown")

        rule = engine.create_rule(rule_dict)

        return {
            "id": rule.id,
            "name": rule.name,
            "description": rule.description,
            "status": rule.status.value,
            "severity": rule.severity.value,
            "severity_score": rule.severity_score,
            "trigger_type": rule.trigger_type.value,
            "pattern": rule.pattern,
            "pattern_flags": rule.pattern_flags,
            "threshold_config": rule.threshold_config,
            "conditions": rule.conditions,
            "actions": rule.actions,
            "tags": rule.tags,
            "created_by": rule.created_by,
            "created_at": rule.created_at.isoformat() if rule.created_at else None,
            "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
            "metadata": rule.metadata,
            "is_enabled": rule.is_enabled,
            "version": rule.version,
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to create custom rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/custom-rules/{rule_id}")
async def update_custom_rule(
    rule_id: str,
    updates: CustomRuleUpdate,
    current_user: dict = Depends(require_admin)
):
    """Update a custom rule."""
    try:
        engine = get_custom_rules_engine()

        update_dict = {k: v for k, v in updates.dict().items() if v is not None}

        rule = engine.update_rule(rule_id, update_dict)
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")

        return {
            "id": rule.id,
            "name": rule.name,
            "description": rule.description,
            "status": rule.status.value,
            "severity": rule.severity.value,
            "severity_score": rule.severity_score,
            "trigger_type": rule.trigger_type.value,
            "pattern": rule.pattern,
            "pattern_flags": rule.pattern_flags,
            "threshold_config": rule.threshold_config,
            "conditions": rule.conditions,
            "actions": rule.actions,
            "tags": rule.tags,
            "created_by": rule.created_by,
            "created_at": rule.created_at.isoformat() if rule.created_at else None,
            "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
            "metadata": rule.metadata,
            "is_enabled": rule.is_enabled,
            "version": rule.version,
        }
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to update custom rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/custom-rules/{rule_id}")
async def delete_custom_rule(
    rule_id: str,
    current_user: dict = Depends(require_admin)
):
    """Delete a custom rule."""
    try:
        engine = get_custom_rules_engine()
        success = engine.delete_rule(rule_id)
        if not success:
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"success": True, "message": "Rule deleted"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete custom rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/custom-rules/{rule_id}/enable")
async def enable_custom_rule(
    rule_id: str,
    current_user: dict = Depends(require_admin)
):
    """Enable a custom rule."""
    try:
        engine = get_custom_rules_engine()
        success = engine.enable_rule(rule_id)
        if not success:
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"success": True, "message": "Rule enabled"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to enable custom rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/custom-rules/{rule_id}/disable")
async def disable_custom_rule(
    rule_id: str,
    current_user: dict = Depends(require_admin)
):
    """Disable a custom rule."""
    try:
        engine = get_custom_rules_engine()
        success = engine.disable_rule(rule_id)
        if not success:
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"success": True, "message": "Rule disabled"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to disable custom rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Review item H16: user-supplied regexes run against user-supplied content.
# CPython's `re` holds the GIL while matching, so THREAD isolation does not
# protect the event loop - a catastrophic pattern ((a+)+$) freezes the whole
# process (verified live 2026-12-26: the server became unresponsive). The
# defense is therefore:
#   1. a nested-quantifier pre-screen (rejects the classic ReDoS shapes), and
#   2. execution in a SEPARATE PROCESS with a hard 5s kill - the child has
#      its own GIL and is terminated on timeout.
_REGEX_TEST_TIMEOUT_S = 5.0
_REGEX_TEST_MAX_CONTENT = 200_000
_REGEX_TEST_MAX_PATTERN = 2_000
_REGEX_TEST_MAX_MATCHES = 1_000


def _looks_like_redos(pattern: str) -> bool:
    # Practical check: scan for "quantifier inside a quantified group".
    # Handles the common (a+)+ / (a|aa+)* shapes without a full parser.
    try:
        depth_stack = []  # True if the group at this depth saw a quantifier
        i = 0
        n = len(pattern)
        while i < n:
            ch = pattern[i]
            if ch == "\\" and i + 1 < n:
                i += 2  # skip escaped char (incl. escaped quantifiers)
                continue
            if ch == "(":
                depth_stack.append(False)
            elif ch == ")":
                saw_quant = depth_stack.pop() if depth_stack else False
                # quantifier directly after the group?
                j = i + 1
                if j < n and pattern[j] in "+*?{":
                    if saw_quant:
                        return True
                elif saw_quant and j < n and pattern[j] == "|":
                    pass  # alternation continuation - keep scanning
            elif ch in "+*" and depth_stack:
                depth_stack[-1] = True
            elif ch == "{" and depth_stack:
                m2 = re.match(r"\{\d+,\}", pattern[i:])
                if m2:
                    depth_stack[-1] = True
                    i += m2.end() - 1
            i += 1
        return False
    except Exception:
        return False


_REGEX_WORKER_SOURCE = r"""
import json, re, sys
from itertools import islice
try:
    payload = json.loads(sys.stdin.read())
except Exception as exc:
    sys.stdout.write(json.dumps({"error": "bad payload: %s" % exc}))
    sys.exit(0)
try:
    compiled = re.compile(payload["pattern"], re.IGNORECASE | re.MULTILINE)
except re.error as exc:
    sys.stdout.write(json.dumps({"invalid_pattern": str(exc)}))
    sys.exit(0)
matches = [m.group(0) for m in islice(compiled.finditer(payload["content"]),
                                      payload["limit"] + 1)]
sys.stdout.write(json.dumps({"matches": matches[:payload["limit"]],
                             "over_limit": len(matches) > payload["limit"]}))
"""


def _run_regex_worker(pattern: str, content: str) -> dict:
    """Run the user regex in a child process; hard-kill after the timeout."""
    import subprocess
    import sys as _sys
    payload = json.dumps({"pattern": pattern, "content": content,
                          "limit": _REGEX_TEST_MAX_MATCHES})
    try:
        proc = subprocess.run(
            [_sys.executable, "-I", "-c", _REGEX_WORKER_SOURCE],
            input=payload, capture_output=True, text=True,
            timeout=_REGEX_TEST_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {"timeout": True}
    except Exception as exc:  # pragma: no cover - defensive
        return {"error": f"worker failed to start: {exc}"}
    try:
        return json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return {"error": (proc.stderr or "worker produced no output").strip()[:300]}


@router.post("/custom-rules/test")
async def test_custom_rule(
    pattern: str = Body(..., embed=True),
    content: str = Body(..., embed=True),
    current_user: dict = Depends(require_analyst)
):
    """Test a custom rule pattern against content (ReDoS-isolated)."""
    if len(pattern or "") > _REGEX_TEST_MAX_PATTERN:
        raise HTTPException(status_code=400,
                            detail=f"pattern too large (max {_REGEX_TEST_MAX_PATTERN} chars)")
    if len(content or "") > _REGEX_TEST_MAX_CONTENT:
        raise HTTPException(status_code=413,
                            detail=f"content too large (max {_REGEX_TEST_MAX_CONTENT} chars)")
    if _looks_like_redos(pattern or ""):
        raise HTTPException(
            status_code=400,
            detail="Pattern rejected: nested quantifiers (e.g. (a+)+) backtrack "
                   "catastrophically (ReDoS). Restructure the pattern.")

    import asyncio
    loop = asyncio.get_event_loop()
    # subprocess.run blocks its thread while WAITING (GIL released), so the
    # event loop stays responsive; the child process absorbs any runaway match.
    result = await loop.run_in_executor(None, _run_regex_worker, pattern, content)

    if result.get("timeout"):
        raise HTTPException(
            status_code=408,
            detail=f"Pattern execution exceeded {_REGEX_TEST_TIMEOUT_S:.0f}s and was "
            "killed - it likely backtracks catastrophically (ReDoS). Simplify it.")
    if "invalid_pattern" in result:
        return {"matches": [], "match_count": 0, "valid_pattern": False,
                "error": result["invalid_pattern"]}
    if "error" in result:
        raise HTTPException(status_code=500, detail=result["error"])
    matches = result.get("matches") or []
    return {
        "matches": matches,
        "match_count": len(matches),
        "truncated": bool(result.get("over_limit")),
        "valid_pattern": True,
    }


@router.post("/custom-rules/export")
async def export_custom_rules(
    file_path: Optional[str] = Body(None, embed=True),
    current_user: dict = Depends(require_admin)
):
    """Export custom rules - streamed back as a download.

    Review item H16: the old code wrote to a CLIENT-SUPPLIED file_path
    (arbitrary write pivot). The parameter is now ignored for writing:
    exports always land under ./data/custom_rules/ and are returned to the
    caller as a file download.
    """
    try:
        engine = get_custom_rules_engine()
        export_dir = Path("./data/custom_rules")
        export_dir.mkdir(parents=True, exist_ok=True)
        name = f"custom_rules_export_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
        path = export_dir / name
        success = engine.export_rules(str(path))
        if not success:
            raise HTTPException(status_code=500, detail="Export failed")
        from fastapi.responses import FileResponse
        return FileResponse(
            path,
            media_type="application/json",
            filename=name,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to export custom rules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/custom-rules/import")
async def import_custom_rules(
    file: UploadFile = File(...),
    current_user: dict = Depends(require_admin)
):
    """Import custom rules from file."""
    try:
        engine = get_custom_rules_engine()
        # Review item H16: uploads were read unbounded (memory exhaustion).
        # 10 MB cap, streamed in chunks.
        max_upload = 10 * 1024 * 1024
        chunks = []
        total = 0
        while True:
            chunk = await file.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_upload:
                raise HTTPException(status_code=413,
                                    detail=f"upload too large (max {max_upload // (1024 * 1024)} MB)")
            chunks.append(chunk)
        content = b"".join(chunks)
        import_dir = Path("./data")
        import_dir.mkdir(parents=True, exist_ok=True)
        import_path = import_dir / f"custom_rules_import_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"

        with open(import_path, 'wb') as f:
            f.write(content)

        success = engine.import_rules(str(import_path))
        if not success:
            raise HTTPException(status_code=500, detail="Import failed")

        return {"success": True, "message": "Rules imported successfully",
                "bytes_received": total}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to import custom rules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# SECRET SCANNING ENDPOINTS
# ============================================================

@router.get("/secret-scanning/rules")
async def list_secret_rules(
    category: Optional[str] = Query(None, description="Filter by category"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    enabled_only: bool = Query(True, description="Only return enabled rules"),
    current_user: dict = Depends(require_analyst)
):
    """List all built-in secret detection patterns."""
    try:
        patterns = BUILTIN_PATTERNS

        if category:
            try:
                cat = PatternCategory(category)
                patterns = [p for p in patterns if p.category == cat]
            except ValueError:
                pass

        if severity:
            try:
                sev = PatternSeverity(severity)
                patterns = [p for p in patterns if p.severity == sev]
            except ValueError:
                pass

        if enabled_only:
            patterns = [p for p in patterns if p.is_enabled]

        return {
            "rules": [
                {
                    "id": p.id,
                    "name": p.name,
                    "regex": p.regex,
                    "category": p.category.value,
                    "severity": p.severity.value,
                    "description": p.description,
                    "examples": p.examples,
                    "tags": p.tags,
                    "is_enabled": p.is_enabled,
                    "confidence": p.confidence,
                    "file_extensions": p.file_extensions,
                    "min_entropy": p.min_entropy,
                    "max_entropy": p.max_entropy,
                }
                for p in patterns
            ],
            "total": len(patterns)
        }
    except Exception as e:
        logger.error(f"Failed to list secret rules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/secret-scanning/categories")
async def get_secret_categories(current_user: dict = Depends(require_analyst)):
    """Get all secret pattern categories."""
    return {
        "categories": [c.value for c in PatternCategory]
    }


@router.post("/secret-scanning/scan")
async def scan_secrets(
    request: SecretScanRequest,
    current_user: dict = Depends(require_analyst)
):
    """Scan content for secrets using built-in patterns."""
    try:
        if not DETECTION_AVAILABLE:
            raise HTTPException(status_code=503, detail="Detection engine not available")

        findings = []
        patterns = BUILTIN_PATTERNS

        # Filter by category if specified
        if request.categories:
            try:
                cats = [PatternCategory(c) for c in request.categories]
                patterns = [p for p in patterns if p.category in cats]
            except ValueError:
                pass

        # Filter by severity
        severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        min_sev_level = severity_order.get(request.min_severity.lower(), 1)
        patterns = [p for p in patterns if severity_order.get(p.severity.value, 1) >= min_sev_level]

        content = request.content
        file_ext = request.file_extension

        for pattern in patterns:
            if not pattern.is_enabled:
                continue

            # Check file extension filter
            if file_ext and pattern.file_extensions:
                if file_ext not in pattern.file_extensions:
                    continue

            try:
                compiled = re.compile(pattern.regex, re.IGNORECASE | re.MULTILINE)
                matches = compiled.finditer(content)

                for match in matches:
                    matched_text = match.group(0)

                    # Calculate entropy if requested
                    entropy = 0.0
                    if request.include_entropy:
                        entropy = calculate_entropy(matched_text)
                        if entropy < pattern.min_entropy or entropy > pattern.max_entropy:
                            continue

                    findings.append({
                        "pattern_id": pattern.id,
                        "pattern_name": pattern.name,
                        "category": pattern.category.value,
                        "severity": pattern.severity.value,
                        "matched_content": matched_text[:200],
                        "match_position": match.start(),
                        "entropy": round(entropy, 2),
                        "confidence": pattern.confidence,
                        "file_path": request.file_path,
                    })
            except re.error:
                continue

        # Run ML detection if requested
        if request.include_ml and DETECTION_AVAILABLE:
            try:
                engine = get_enhanced_engine()
                # Use the pattern manager directly for now
                ml_findings = engine.ml_detector.predict(content, context={"file_path": request.file_path})
                if ml_findings:
                    findings.append({
                        "pattern_id": "ml_detection",
                        "pattern_name": "ML-based Detection",
                        "category": ml_findings.category.value if hasattr(ml_findings.category, 'value') else str(ml_findings.category),
                        "severity": ml_findings.severity,
                        "matched_content": content[:200],
                        "confidence": ml_findings.confidence,
                        "file_path": request.file_path,
                        "source": "ml"
                    })
            except Exception as e:
                logger.warning(f"ML detection failed: {e}")

        return {
            "findings": findings,
            "total": len(findings),
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to scan secrets: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/secret-scanning/scan/file")
async def scan_file_secrets(
    file: UploadFile = File(...),
    categories: Optional[str] = Query(None),
    min_severity: str = Query("low"),
    include_entropy: bool = Query(True),
    include_ml: bool = Query(True),
    current_user: dict = Depends(require_analyst)
):
    """Scan an uploaded file for secrets."""
    try:
        content = await file.read()
        text_content = content.decode('utf-8', errors='ignore')
        file_ext = Path(file.filename).suffix if file.filename else ""

        cat_list = categories.split(",") if categories else None

        request = SecretScanRequest(
            content=text_content,
            file_path=file.filename,
            file_extension=file_ext,
            categories=cat_list,
            min_severity=min_severity,
            include_entropy=include_entropy,
            include_ml=include_ml
        )

        return await scan_secrets(request, current_user)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to scan file: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# GIT HISTORY ANALYSIS ENDPOINTS
# ============================================================

@router.post("/git-history/analyze")
async def analyze_git_history(
    request: GitHistoryRequest,
    current_user: dict = Depends(require_analyst)
):
    """Analyze git commit history for secrets and anomalies."""
    try:
        if not DETECTION_AVAILABLE:
            raise HTTPException(status_code=503, detail="Detection engine not available")

        repo_path = _confined_repo(request.repo_path)  # C4: scan-root confined

        # Use GitHistoryAnalyzer
        git_analyzer = get_git_analyzer(str(repo_path))

        # Get commit history
        commits = git_analyzer.get_commit_history(
            file_path=None,
            max_commits=request.max_commits
        )

        # Analyze for suspicious commits
        suspicious = git_analyzer.detect_suspicious_commits(max_commits=request.max_commits)

        # Get contributors
        contributors = git_analyzer.get_contributors()

        # Get file history for changed files
        file_changes = {}
        for commit in commits[:50]:  # Limit to first 50
            for file in commit.get("files", []):
                file_changes[file] = file_changes.get(file, 0) + 1

        # Calculate risk score
        risk_score = min(len(suspicious) * 10 + len(commits) * 0.1, 100)

        return {
            "repo_path": request.repo_path,
            "commits_analyzed": len(commits),
            "findings": suspicious,
            "contributors": contributors,
            "file_changes": file_changes,
            "risk_score": round(risk_score, 2),
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to analyze git history: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/git-history/contributors")
async def get_git_contributors(
    repo_path: str = Query(...),
    since: Optional[str] = Query(None),
    until: Optional[str] = Query(None),
    current_user: dict = Depends(require_analyst)
):
    """Get contributor statistics from git history."""
    try:
        if not DETECTION_AVAILABLE:
            raise HTTPException(status_code=503, detail="Detection engine not available")

        repo = _confined_repo(repo_path)  # C4: scan-root confined

        # Use GitAnalyzer to get contributors
        git_analyzer = get_git_analyzer(str(repo))

        contributors = git_analyzer.get_contributors()

        return {"contributors": contributors}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get contributors: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# STAGED FILES (PRE-COMMIT) ENDPOINTS
# ============================================================

@router.post("/staged-files/scan")
async def scan_staged_files(
    request: StagedFilesRequest,
    current_user: dict = Depends(require_analyst)
):
    """Scan staged files for secrets before commit."""
    try:
        if not DETECTION_AVAILABLE:
            raise HTTPException(status_code=503, detail="Detection engine not available")

        repo_path = _confined_repo(request.repo_path)  # C4: scan-root confined

        # Use StagedFileAnalyzer
        staged_analyzer = get_staged_analyzer(str(repo_path))

        # Scan staged files for secrets
        results = staged_analyzer.scan_staged_for_secrets()

        return {
            "repo_path": request.repo_path,
            "files_scanned": len(results.get("staged_files", [])),
            "findings": results.get("findings", []),
            "total_findings": len(results.get("findings", [])),
            "blocked": len(results.get("findings", [])) > 0,
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to scan staged files: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/staged-files/status")
async def get_staged_files_status(
    repo_path: str = Query(...),
    current_user: dict = Depends(require_analyst)
):
    """Get status of staged files."""
    try:
        repo = _confined_repo(repo_path)  # C4: scan-root confined

        # Use StagedFileAnalyzer
        staged_analyzer = get_staged_analyzer(str(repo))

        # Get staged changes
        staged_changes = staged_analyzer.get_staged_changes()

        staged = []
        for file_path, diff in staged_changes.items():
            staged.append({"file": file_path, "diff_lines": len(diff.split('\n'))})

        return {
            "repo_path": repo_path,
            "staged": staged,
            "has_staged": len(staged) > 0,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get staged status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# COMPLIANCE REPORTING ENDPOINTS
# ============================================================

@router.get("/compliance/reports")
async def list_compliance_reports(
    framework: Optional[str] = Query(None),
    current_user: dict = Depends(require_analyst)
):
    """List generated compliance reports."""
    try:
        reports_dir = Path("./data/compliance_reports")
        reports_dir.mkdir(parents=True, exist_ok=True)

        reports = []
        for f in reports_dir.glob("*.json"):
            try:
                data = json.loads(f.read_text())
                if framework is None or data.get("framework") == framework:
                    reports.append({
                        "id": f.stem,
                        "framework": data.get("framework"),
                        "period_start": data.get("period_start"),
                        "period_end": data.get("period_end"),
                        "generated_at": data.get("generated_at"),
                        "status": data.get("status", "completed"),
                        "findings_count": data.get("findings_count", 0),
                    })
            except Exception:
                pass

        reports.sort(key=lambda x: x.get("generated_at", ""), reverse=True)
        return {"reports": reports, "total": len(reports)}
    except Exception as e:
        logger.error(f"Failed to list compliance reports: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/compliance/report")
async def generate_compliance_report(
    request: ComplianceReportRequest,
    current_user: dict = Depends(require_admin)
):
    """Generate a compliance report from REAL findings data.

    Review item H20: this endpoint used to write a fake status:"completed"
    report with empty findings/evidence/recommendations, polluting the
    reports listing with paperwork that never assessed anything. It now runs
    the real ComplianceReporter engine over the database (same engine as
    /api/reports/generate/{framework}) and stores the genuine result.
    """
    try:
        import sqlite3
        from dataclasses import asdict
        from ..scanner.compliance import ComplianceReporter

        fw = str(getattr(request, "framework", "") or "gdpr").strip().lower()
        if fw not in {"gdpr", "soc2", "hipaa"}:
            raise HTTPException(
                status_code=400, detail="Invalid framework. Use: gdpr, soc2, hipaa")

        db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
        if not db_url.startswith("sqlite:///"):
            raise HTTPException(status_code=501,
                                detail="Report generation requires the SQLite backend")
        db_path = Path(db_url[len("sqlite:///"):])
        if not db_path.is_absolute():
            db_path = Path(__file__).resolve().parent.parent.parent / db_path
        if not db_path.exists():
            raise HTTPException(status_code=503,
                                detail="Database not initialized - run DB init/migrations first")

        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            # 2026-12-28 integrity fix (H20 follow-up): LEFT JOINs so findings
            # with dangling user/repo references are NEVER silently dropped
            # from a compliance report - a report must reflect ALL findings,
            # even if the joined labels are unknown.
            findings = [dict(r) for r in conn.execute("""
                SELECT f.id, f.severity, f.status, f.rule_id, f.rule_name, f.category,
                       f.file_path, f.file_hash_sha256, f.first_seen_at, f.last_seen_at,
                       f.remediated_at,
                       COALESCE(u.company_user_id, '(unknown user)') AS company_user_id,
                       COALESCE(u.github_username, '(unknown user)') AS github_username,
                       COALESCE(r.repo_full_name, '(unknown repo)') AS repo_full_name
                FROM findings f
                LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
                LEFT JOIN repositories r ON r.id = f.repository_id
            """).fetchall()]
            audit_rows = [dict(r) for r in conn.execute(
                "SELECT event_time, actor, event_type, entity_type, entity_id, details_json "
                "FROM audit_log ORDER BY id DESC LIMIT 500"
            ).fetchall()]
        finally:
            conn.close()

        period_end_dt = datetime.now(timezone.utc)
        generators = {
            "gdpr": "generate_gdpr_report",
            "soc2": "generate_soc2_report",
            "hipaa": "generate_hipaa_report",
        }
        period_start = str(getattr(request, "period_start", "") or "").strip() or \
            (period_end_dt - timedelta(days=90)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        period_end = str(getattr(request, "period_end", "") or "").strip() or \
            period_end_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

        reporter = ComplianceReporter(findings, audit_rows)
        report = getattr(reporter, generators[fw])(period_start, period_end)
        payload = asdict(report)

        report_id = f"compliance_{fw}_{period_end_dt.strftime('%Y%m%d_%H%M%S')}"
        payload["id"] = report_id
        payload["framework"] = fw
        payload["generated_by"] = current_user.get("id", "unknown")
        payload["status"] = "completed"
        payload["summary"] = {
            "total_findings": payload.get("total_findings", 0),
            "critical": payload.get("critical_findings", 0),
            "high": payload.get("high_findings", 0),
        }

        reports_dir = Path("./data/compliance_reports")
        reports_dir.mkdir(parents=True, exist_ok=True)
        report_path = reports_dir / f"{_safe_id(report_id)}.json"
        report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

        return payload
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to generate compliance report: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/compliance/reports/{report_id}")
async def get_compliance_report(
    report_id: str,
    current_user: dict = Depends(require_analyst)
):
    """Get a specific compliance report."""
    try:
        # H14: validate the id before it becomes a path component
        report_path = Path("./data/compliance_reports") / f"{_safe_id(report_id)}.json"
        if not report_path.exists():
            raise HTTPException(status_code=404, detail="Report not found")

        data = json.loads(report_path.read_text())
        return data
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get compliance report: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# DOWNLOAD TRACKING ENDPOINTS
# ============================================================

@router.get("/download-tracking")
async def list_download_tracking(
    repo_url: Optional[str] = Query(None),
    current_user: dict = Depends(require_analyst)
):
    """List download tracking configurations."""
    try:
        tracking_dir = Path("./data/download_tracking")
        tracking_dir.mkdir(parents=True, exist_ok=True)

        configs = []
        for f in tracking_dir.glob("*.json"):
            try:
                data = json.loads(f.read_text())
                if repo_url is None or data.get("repo_url") == repo_url:
                    configs.append(data)
            except Exception:
                pass

        return {"configs": configs, "total": len(configs)}
    except Exception as e:
        logger.error(f"Failed to list download tracking: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/download-tracking")
async def create_download_tracking(
    request: DownloadTrackingRequest,
    current_user: dict = Depends(require_admin)
):
    """Create a download tracking configuration (honeytoken)."""
    try:
        import secrets

        honeytoken = request.honeytoken or secrets.token_urlsafe(32)

        config = {
            "id": f"dt_{uuid.uuid4().hex[:12]}",
            "repo_url": request.repo_url,
            "honeytoken": honeytoken,
            "track_anonymous": request.track_anonymous,
            "alert_on_download": request.alert_on_download,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "created_by": current_user.get("id", "unknown"),
            "downloads": [],
        }

        tracking_dir = Path("./data/download_tracking")
        tracking_dir.mkdir(parents=True, exist_ok=True)

        config_path = tracking_dir / f"{config['id']}.json"
        config_path.write_text(json.dumps(config, indent=2))

        return config
    except Exception as e:
        logger.error(f"Failed to create download tracking: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/download-tracking/{tracking_id}")
async def get_download_tracking(
    tracking_id: str,
    current_user: dict = Depends(require_analyst)
):
    """Get download tracking details."""
    try:
        # H14: validate the id before it becomes a path component
        config_path = Path("./data/download_tracking") / f"{_safe_id(tracking_id)}.json"
        if not config_path.exists():
            raise HTTPException(status_code=404, detail="Tracking config not found")

        data = json.loads(config_path.read_text())
        return data
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get download tracking: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/download-tracking/{tracking_id}/record")
async def record_download(
    tracking_id: str,
    ip: str = Body(...),
    user_agent: str = Body(...),
    referrer: Optional[str] = Body(None),
    current_user: dict = Depends(require_analyst)
):
    """Record a download event."""
    try:
        # H14: this endpoint WRITES the resolved file - id must be validated
        config_path = Path("./data/download_tracking") / f"{_safe_id(tracking_id)}.json"
        if not config_path.exists():
            raise HTTPException(status_code=404, detail="Tracking config not found")

        data = json.loads(config_path.read_text())

        download = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "ip": ip,
            "user_agent": user_agent,
            "referrer": referrer,
        }

        data["downloads"].append(download)
        config_path.write_text(json.dumps(data, indent=2))

        return {"success": True, "download": download}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to record download: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# LEAK ATTRIBUTION ENDPOINTS
# ============================================================

@router.post("/leak-attribution/investigate")
async def investigate_leak(
    request: LeakAttributionRequest,
    current_user: dict = Depends(require_analyst)
):
    """Investigate a leak and attribute to contributors."""
    try:
        if not DETECTION_AVAILABLE:
            raise HTTPException(status_code=503, detail="Detection engine not available")

        results = {
            "file_path": request.file_path,
            "content_hash": request.content_hash,
            "repo_url": request.repo_url,
            "attribution": {},
            "suspect_commits": [],
            "suspect_contributors": [],
            "timeline": [],
            "confidence": 0.0,
        }

        if request.repo_url:
            # C4: only LOCAL paths inside the scan root get git analysis.
            # Remote URLs cannot be analyzed here; skip them (old behavior
            # silently walked ANY existing server path, e.g. ~/.ssh).
            try:
                repo_path = confine_path(
                    request.repo_url, scan_root(), must_exist=True, must_be_dir=True)
            except PathGuardError:
                repo_path = None
            if repo_path is not None:
                try:
                    git_analyzer = get_git_analyzer(str(repo_path))

                    if request.content_hash:
                        # Find secret history
                        secret_history = git_analyzer.find_secret_history(
                            pattern=request.content_hash,
                            file_path=request.file_path
                        )
                        results["suspect_commits"] = secret_history
                    else:
                        # Use git blame
                        blame = git_analyzer.get_file_blame(request.file_path)
                        results["attribution"] = blame
                except Exception as e:
                    logger.warning(f"Attribution analysis failed: {e}")
                    results["error"] = str(e)

        return results
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to investigate leak: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/leak-attribution/history")
async def get_leak_history(
    repo_path: str = Query(...),
    file_path: Optional[str] = Query(None),
    current_user: dict = Depends(require_analyst)
):
    """Get leak investigation history."""
    try:
        history_dir = Path("./data/leak_attribution")
        history_dir.mkdir(parents=True, exist_ok=True)

        history = []
        for f in history_dir.glob("*.json"):
            try:
                data = json.loads(f.read_text())
                if file_path is None or data.get("file_path") == file_path:
                    history.append(data)
            except Exception:
                pass

        history.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        return {"history": history, "total": len(history)}
    except Exception as e:
        logger.error(f"Failed to get leak history: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# ENTERPRISE SECRETS ENDPOINTS
# ============================================================

@router.post("/enterprise-secrets/scan")
async def scan_enterprise_secrets(
    request: EnterpriseSecretsRequest,
    current_user: dict = Depends(require_analyst)
):
    """Comprehensive enterprise secret scan."""
    try:
        if not DETECTION_AVAILABLE:
            raise HTTPException(status_code=503, detail="Detection engine not available")

        repo_path = _confined_repo(request.repo_path)  # C4: scan-root confined

        # Use EnhancedDetectionEngine with repo path
        engine = get_enhanced_engine(str(repo_path))

        # Run detection on repo files
        findings = []
        import os
        for root, dirs, files in os.walk(repo_path):
            # Skip .git directory
            if '.git' in root:
                continue
            for file in files:
                file_path = Path(root) / file
                try:
                    content = file_path.read_text(encoding='utf-8', errors='ignore')
                    if content.strip():
                        # Use the detect method
                        event = {
                            "content": content,
                            "file_path": str(file_path),
                            "repo_path": str(repo_path)
                        }
                        detections = await engine.detect(event)
                        for d in detections:
                            d["file"] = str(file_path.relative_to(repo_path))
                            findings.append(d)
                except Exception:
                    continue

        # Filter by confidence
        if request.min_confidence > 0:
            findings = [f for f in findings if f.get("confidence", 1.0) >= request.min_confidence]

        # Group by category and severity
        by_category = {}
        by_severity = {}
        for f in findings:
            cat = f.get("category", "unknown")
            sev = f.get("severity", "unknown")
            by_category[cat] = by_category.get(cat, 0) + 1
            by_severity[sev] = by_severity.get(sev, 0) + 1

        return {
            "repo_path": request.repo_path,
            "scan_type": request.scan_type,
            "findings": findings,
            "total_findings": len(findings),
            "by_category": by_category,
            "by_severity": by_severity,
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to scan enterprise secrets: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/enterprise-secrets/status")
async def get_enterprise_secrets_status(
    repo_path: str = Query(...),
    current_user: dict = Depends(require_analyst)
):
    """Get enterprise secrets scan status."""
    try:
        repo = _confined_repo(repo_path)  # C4: scan-root confined

        return {
            "repo_path": repo_path,
            "last_scan": None,
            "pending_scans": 0,
            "total_findings": 0,
            "remediated": 0,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get enterprise secrets status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# BUILT-IN PATTERNS ENDPOINTS
# ============================================================

@router.get("/builtin-patterns")
async def list_builtin_patterns(
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    current_user: dict = Depends(require_analyst)
):
    """List all built-in detection patterns."""
    try:
        patterns = BUILTIN_PATTERNS

        if category:
            try:
                cat = PatternCategory(category)
                patterns = [p for p in patterns if p.category == cat]
            except ValueError:
                pass

        if severity:
            try:
                sev = PatternSeverity(severity)
                patterns = [p for p in patterns if p.severity == sev]
            except ValueError:
                pass

        return {
            "patterns": [
                {
                    "id": p.id,
                    "name": p.name,
                    "regex": p.regex,
                    "category": p.category.value,
                    "severity": p.severity.value,
                    "description": p.description,
                    "examples": p.examples,
                    "tags": p.tags,
                    "is_enabled": p.is_enabled,
                    "confidence": p.confidence,
                    "file_extensions": p.file_extensions,
                    "min_entropy": p.min_entropy,
                    "max_entropy": p.max_entropy,
                }
                for p in patterns
            ],
            "total": len(patterns)
        }
    except Exception as e:
        logger.error(f"Failed to list built-in patterns: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/builtin-patterns/categories")
async def get_builtin_categories(current_user: dict = Depends(require_analyst)):
    """Get all built-in pattern categories."""
    return {
        "categories": [c.value for c in PatternCategory]
    }


@router.get("/builtin-patterns/stats")
async def get_builtin_stats(current_user: dict = Depends(require_analyst)):
    """Get statistics about built-in patterns."""
    try:
        patterns = BUILTIN_PATTERNS

        by_category = {}
        by_severity = {}

        for p in patterns:
            by_category[p.category.value] = by_category.get(p.category.value, 0) + 1
            by_severity[p.severity.value] = by_severity.get(p.severity.value, 0) + 1

        return {
            "total": len(patterns),
            "by_category": by_category,
            "by_severity": by_severity,
        }
    except Exception as e:
        logger.error(f"Failed to get built-in stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    import math
    if not text:
        return 0.0

    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1

    entropy = 0.0
    length = len(text)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


# Export the router
__all__ = ["router"]
