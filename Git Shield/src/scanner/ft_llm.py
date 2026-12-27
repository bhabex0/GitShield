"""LLM-assisted security code review.

The previous implementation was rule-only.  This module adds the assistant
half while keeping the deterministic engine as a guaranteed floor:

* ``LLMProvider`` - an Ollama-compatible / OpenAI-compatible HTTP client with
  automatic discovery (``GITSHIELD_LLM_BASE_URL``, ``OLLAMA_HOST``,
  ``GITSHIELD_LLM_MODEL``) and a reachability probe.
* ``build_review_prompt`` - assembles the diff, the surrounding file context
  and the deterministic rule findings into a structured prompt that asks for
  JSON output.
* ``parse_llm_review`` - validates and normalises the model response into
  review comments; anything the model returns that does not match the schema
  is rejected rather than trusted.
* ``review_with_llm`` - merges LLM findings with the rule findings, de-duplicates
  them and produces the final verdict.  When no model is reachable the result
  says exactly that and returns the deterministic findings unchanged.

Honesty boundary: the report always states which engine produced the result
(``llm`` or ``rules``) and whether the model was reachable.  A model that is
not installed is never reported as if it had reviewed the code.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_TIMEOUT = float(os.getenv("GITSHIELD_LLM_TIMEOUT", "90"))
MAX_PROMPT_CHARS = 24000

SYSTEM_PROMPT = (
    "You are a senior application-security reviewer. Review the supplied diff for "
    "real vulnerabilities. Report only issues that are concretely present in the "
    "changed lines. Respond with strict JSON of the form "
    '{"comments": [{"path": "...", "line": 0, "severity": "critical|high|medium|low", '
    '"title": "...", "remediation": "...", "snippet": "..."}]}. '
    "Return no prose outside the JSON object. If there are no issues, return "
    '{"comments": []}.'
)


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Provider discovery + client
# ---------------------------------------------------------------------------

def discover_provider(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Find a usable LLM endpoint, preferring explicit configuration."""
    config = config or {}
    base_url = (
        config.get("base_url")
        or os.getenv("GITSHIELD_LLM_BASE_URL")
        or os.getenv("OLLAMA_HOST")
        or "http://127.0.0.1:11434"
    ).strip().rstrip("/")
    model = (
        config.get("model")
        or os.getenv("GITSHIELD_LLM_MODEL")
        or ""
    ).strip()
    api_key = config.get("api_key") or os.getenv("GITSHIELD_LLM_API_KEY") or ""
    flavour = str(config.get("flavour") or os.getenv("GITSHIELD_LLM_FLAVOUR") or "").strip().lower()
    if not flavour:
        flavour = "openai" if "/v1" in base_url else "ollama"

    if not model and flavour == "ollama":
        model = _first_ollama_model(base_url) or ""
    if not model:
        model = _first_openai_model(base_url, api_key) or ""

    return {
        "base_url": base_url,
        "model": model,
        "api_key": api_key,
        "flavour": flavour,
        "timeout": float(config.get("timeout") or DEFAULT_TIMEOUT),
    }


def _http_json(url: str, payload: Optional[Dict[str, Any]] = None,
               headers: Optional[Dict[str, str]] = None,
               timeout: float = 10.0, method: str = "GET") -> Tuple[int, Any]:
    try:
        import requests
    except Exception:
        return 0, {"error": "the 'requests' package is not installed"}
    try:
        response = requests.request(method, url, json=payload, headers=headers or {},
                                    timeout=timeout)
        try:
            body = response.json()
        except Exception:
            body = {"raw": response.text[:4000]}
        return response.status_code, body
    except Exception as exc:
        return 0, {"error": str(exc)}


def _first_ollama_model(base_url: str) -> Optional[str]:
    status, body = _http_json(f"{base_url}/api/tags", timeout=6.0)
    if status != 200 or not isinstance(body, dict):
        return None
    models = body.get("models") or []
    names = [str(m.get("name") or m.get("model") or "") for m in models if isinstance(m, dict)]
    names = [n for n in names if n]
    if not names:
        return None
    # prefer a chat-capable small model that is actually present
    for preferred in ("qwen2.5:3b", "qwen3.5:4b", "llama3.2:3b", "llama3.1:8b"):
        for name in names:
            if name.startswith(preferred):
                return name
    return names[0]


def _first_openai_model(base_url: str, api_key: str) -> Optional[str]:
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    status, body = _http_json(f"{base_url}/v1/models", headers=headers, timeout=6.0)
    if status != 200 or not isinstance(body, dict):
        return None
    data = body.get("data") or []
    for item in data:
        if isinstance(item, dict) and item.get("id"):
            return str(item["id"])
    return None


def probe_provider(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Check whether the configured model endpoint is reachable."""
    provider = discover_provider(config)
    started = time.time()
    if provider["flavour"] == "ollama":
        status, body = _http_json(f"{provider['base_url']}/api/tags", timeout=6.0)
        models: List[str] = []
        if status == 200 and isinstance(body, dict):
            models = [str(m.get("name") or "") for m in (body.get("models") or [])
                      if isinstance(m, dict)]
        available = status == 200 and bool(provider.get("model"))
        detail = (f"model {provider['model']} is available" if available
                  else f"endpoint reachable but no model selected (HTTP {status})"
                  if status == 200 else f"endpoint not reachable: {body.get('error')}")
    else:
        headers = {"Authorization": f"Bearer {provider['api_key']}"} if provider["api_key"] else {}
        status, body = _http_json(f"{provider['base_url']}/v1/models", headers=headers, timeout=6.0)
        available = status == 200
        detail = ("model endpoint reachable" if available
                  else f"endpoint not reachable (HTTP {status}): {body.get('error')}")
    return {
        "available": available,
        "provider": provider,
        "models": models[:25],
        "latency_ms": int((time.time() - started) * 1000),
        "detail": detail,
    }


def _call_ollama(provider: Dict[str, Any], prompt: str) -> Tuple[int, str]:
    payload = {
        "model": provider["model"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "options": {"temperature": 0.1, "num_ctx": 4096},
    }
    status, body = _http_json(f"{provider['base_url']}/api/chat", payload=payload,
                               timeout=provider["timeout"], method="POST")
    if status != 200 or not isinstance(body, dict):
        return status, ""
    message = body.get("message") or {}
    return status, str(message.get("content") or "")


def _call_openai(provider: Dict[str, Any], prompt: str) -> Tuple[int, str]:
    headers = {"Content-Type": "application/json"}
    if provider.get("api_key"):
        headers["Authorization"] = f"Bearer {provider['api_key']}"
    payload = {
        "model": provider["model"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
    }
    status, body = _http_json(f"{provider['base_url']}/v1/chat/completions", payload=payload,
                               headers=headers, timeout=provider["timeout"], method="POST")
    if status != 200 or not isinstance(body, dict):
        return status, ""
    choices = body.get("choices") or []
    if not choices:
        return status, ""
    message = choices[0].get("message") or {}
    return status, str(message.get("content") or "")


# ---------------------------------------------------------------------------
# Prompt construction
# ---------------------------------------------------------------------------

def build_review_prompt(diff_text: str, rule_findings: List[Dict[str, Any]],
                        extra_files: Optional[List[Dict[str, Any]]] = None) -> str:
    """Build the structured review prompt (bounded in size)."""
    diff = str(diff_text or "")
    if len(diff) > MAX_PROMPT_CHARS:
        diff = diff[:MAX_PROMPT_CHARS] + "\n... [diff truncated]"
    lines = [
        "Review the following unified diff for security defects.",
        "",
        "--- DIFF ---",
        diff or "(no diff supplied)",
        "",
        "--- DETERMINISTIC FINDINGS (already detected, do not repeat) ---",
    ]
    for finding in (rule_findings or [])[:50]:
        lines.append(
            f"- {finding.get('path')}:{finding.get('line')} [{finding.get('severity')}] "
            f"{finding.get('title')} - {finding.get('remediation')}"
        )
    if not rule_findings:
        lines.append("(none)")
    context = []
    for item in (extra_files or [])[:5]:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or item.get("file_path") or "file")
        content = str(item.get("content") or "")[:4000]
        context.append(f"--- FILE {path} ---\n{content}")
    if context:
        lines.extend(["", "--- FILE CONTEXT ---", *context])
    lines.extend([
        "",
        "Return strict JSON: {\"comments\": [{\"path\", \"line\", \"severity\", \"title\", "
        "\"remediation\", \"snippet\"}]}. Only report real issues in the added lines.",
    ])
    return "\n".join(lines)


def parse_llm_review(raw: str) -> Dict[str, Any]:
    """Parse and validate a model response into structured comments."""
    text = str(raw or "").strip()
    if not text:
        return {"comments": [], "error": "the model returned an empty response", "parsed": False}
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*", "", text)
        text = re.sub(r"```\s*$", "", text).strip()
    try:
        payload = json.loads(text)
    except Exception:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return {"comments": [], "error": "the model response was not valid JSON",
                    "parsed": False}
        try:
            payload = json.loads(match.group(0))
        except Exception as exc:
            return {"comments": [], "error": f"the model response was not valid JSON: {exc}",
                    "parsed": False}
    if isinstance(payload, list):
        payload = {"comments": payload}
    if not isinstance(payload, dict):
        return {"comments": [], "error": "the model response had an unexpected shape",
                "parsed": False}
    raw_comments = payload.get("comments")
    if not isinstance(raw_comments, list):
        return {"comments": [], "error": "the model response contained no comments array",
                "parsed": False}

    comments: List[Dict[str, Any]] = []
    rejected: List[str] = []
    for item in raw_comments:
        if not isinstance(item, dict):
            rejected.append("comment was not an object")
            continue
        severity = str(item.get("severity") or "medium").lower()
        if severity not in ("critical", "high", "medium", "low"):
            severity = "medium"
        title = str(item.get("title") or item.get("issue") or "").strip()
        if not title:
            rejected.append("comment without a title")
            continue
        comments.append({
            "path": str(item.get("path") or "unknown"),
            "line": int(item.get("line") or 0),
            "severity": severity,
            "title": title,
            "remediation": str(item.get("remediation") or item.get("fix") or ""),
            "snippet": str(item.get("snippet") or "")[:200],
            "source": "llm",
        })
    return {"comments": comments, "rejected": rejected, "parsed": True, "error": None}


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def _dedupe(comments: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for comment in comments:
        key = (str(comment.get("path") or "").lower(),
               re.sub(r"[^a-z0-9]+", " ", str(comment.get("title") or "").lower()).strip())
        if key in seen:
            existing = seen[key]
            if comment.get("source") == "llm" and existing.get("source") == "rules":
                seen[key] = comment
            continue
        seen[key] = comment
    return list(seen.values())


def review_with_llm(
    diff_text: str,
    extra_files: Optional[List[Dict[str, Any]]] = None,
    *,
    provider_config: Optional[Dict[str, Any]] = None,
    use_llm: bool = True,
) -> Dict[str, Any]:
    """Run the deterministic review and, when possible, augment it with an LLM."""
    from .future_tech import review_code_diff

    deterministic = review_code_diff(diff_text, extra_files)
    rule_comments = list(deterministic.get("comments") or [])
    result: Dict[str, Any] = {
        **deterministic,
        "llm": {
            "requested": bool(use_llm),
            "available": False,
            "used": False,
            "provider": None,
            "model": None,
            "detail": "LLM review was not requested",
        },
    }
    if not use_llm:
        return result

    provider = discover_provider(provider_config)
    result["llm"]["provider"] = provider["base_url"]
    result["llm"]["model"] = provider.get("model")
    if not provider.get("model"):
        result["llm"]["detail"] = (
            "No model is configured or discoverable; the deterministic engine produced the review."
        )
        return result

    prompt = build_review_prompt(diff_text, rule_comments, extra_files)
    status, raw = (_call_ollama(provider, prompt) if provider["flavour"] == "ollama"
                   else _call_openai(provider, prompt))
    if status != 200 or not raw:
        result["llm"]["available"] = False
        result["llm"]["detail"] = (
            f"The model endpoint did not answer (HTTP {status}); the deterministic engine "
            "produced the review."
        )
        return result

    parsed = parse_llm_review(raw)
    result["llm"]["available"] = True
    result["llm"]["used"] = bool(parsed.get("comments"))
    result["llm"]["parsed"] = parsed.get("parsed")
    result["llm"]["rejected"] = parsed.get("rejected") or []
    result["llm"]["error"] = parsed.get("error")
    if parsed.get("error"):
        result["llm"]["detail"] = (
            f"The model answered but its response could not be validated ({parsed['error']}); "
            "the deterministic engine produced the review."
        )
        return result

    merged = _dedupe(rule_comments + parsed["comments"])
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    merged.sort(key=lambda c: order.get(c.get("severity", "low"), 4))
    blocking = sum(1 for c in merged if c.get("severity") in ("critical", "high"))
    result.update({
        "engine": "code-review-llm-assisted",
        "comments": merged[:500],
        "total_comments": len(merged),
        "blocking": blocking,
        "verdict": ("changes-requested" if blocking else
                    "approve-with-comments" if merged else "approve"),
        "rule_comments": len(rule_comments),
        "llm_comments": len(parsed["comments"]),
        "note": (
            "Security review by the deterministic rule engine augmented with a local LLM review. "
            f"Engine used: {'LLM + rules' if result['llm']['used'] else 'rules only'}."
        ),
    })
    result["llm"]["detail"] = (
        f"{len(parsed['comments'])} model comment(s) merged with {len(rule_comments)} rule finding(s)."
        if result["llm"]["used"] else
        "The model was reachable but reported no additional issues."
    )
    return result
