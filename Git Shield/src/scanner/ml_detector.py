"""
Secret candidate detection with an optional TF-IDF + Random Forest backend.

The detector uses the historical entropy/keyword heuristic only when no model is
configured or a configured model cannot be loaded. Model artifacts are Python
pickles: load only trusted local files because unpickling can execute arbitrary
code. Candidate values are redacted in findings and are never logged.
"""

import logging
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


@dataclass
class MLFinding:
    """ML-detected secret finding."""

    rule_id: str
    rule_name: str
    category: str
    severity: str
    confidence: float
    evidence_redacted: str
    match_count: int
    file_path: str
    file_url: str
    ml_score: float
    combined_score: float
    entity_type: str
    source: str = "ml_detector"


@dataclass
class _Candidate:
    """An in-memory candidate. Its raw value must not appear in logs/findings."""

    token: str
    context: str
    start: int
    match_count: int = 1

    @property
    def model_input(self) -> str:
        if self.context:
            return f"{self.token}\n{self.context}"
        return self.token


class MLSecretDetector:
    """Detect secret candidates using a trained model or an explicit fallback.

    Args:
        entropy_threshold: Shannon entropy threshold used by the fallback only.
        min_length: Minimum candidate length.
        model_path: Optional trusted local artifact created by ``model_trainer``.

    When ``model_path`` loads successfully, candidate decisions come exclusively
    from a TfidfVectorizer + RandomForestClassifier pipeline. If no model is
    configured, ``backend`` is ``heuristic`` and ``model_status`` is
    ``not_configured``. A failed load uses the fallback but reports
    ``model_status == 'unavailable'`` and a non-empty ``model_error``.
    """

    SECRET_KEYWORDS = [
        "password", "passwd", "pwd", "secret", "api_key",
        "access_token", "secret_key", "private_key", "client_secret",
        "auth_token", "session_token", "session_key", "encryption_key",
        "decryption_key", "signing_key", "hmac_key", "db_password",
        "database_password", "db_pass", "db_passwd", "redis_password",
        "mongodb_password", "postgres_password", "mysql_password",
        "api_secret", "auth_secret", "webhook_secret", "signing_secret",
        "verification_secret", "encryption_secret", "stripe_secret",
        "sendgrid_api_key", "twilio_api_key", "sendgrid_secret",
        "twilio_secret", "slack_webhook", "github_token",
        "github_access_token", "github_pat", "aws_secret_key",
        "aws_access_key", "aws_secret_access_key", "azure_secret",
        "azure_client_secret", "gcp_secret", "google_client_secret",
        "firebase_secret", "firebase_api_key",
    ]

    # Keep candidates reasonably token-like while allowing common password
    # punctuation. The model, rather than these expressions, makes decisions.
    _CHARS = r"A-Za-z0-9_./+=@#$%!^&*~:-"
    _CANDIDATE_PATTERNS = (
        re.compile(rf'["\']([{_CHARS}]{{8,}})["\']'),
        re.compile(rf'(?:=|:)\s*["\']?([{_CHARS}]{{8,}})["\']?'),
        re.compile(
            rf'(?<![{_CHARS}])([{_CHARS}]{{20,}})(?![{_CHARS}])'
        ),
    )

    def __init__(
        self,
        entropy_threshold: float = 3.5,
        min_length: int = 8,
        model_path: str | Path | None = None,
    ):
        self.entropy_threshold = entropy_threshold
        self.min_length = min_length
        self.model_path: Path | None = None
        self.model_metadata: dict[str, Any] = {}
        self.model_error: str | None = None
        self.model_status = "not_configured"
        self.backend = "heuristic"
        self._pipeline: Any = None

        if model_path is not None:
            self.load_model(model_path)

    @property
    def model_loaded(self) -> bool:
        """Whether a usable TF-IDF + Random Forest pipeline is loaded."""

        return self._pipeline is not None

    @property
    def using_ml(self) -> bool:
        """Alias that distinguishes actual model inference from heuristics."""

        return self.model_loaded

    def get_model_status(self) -> dict[str, Any]:
        """Return backend state without exposing training examples or secrets."""

        return {
            "backend": self.backend,
            "status": self.model_status,
            "model_loaded": self.model_loaded,
            "model_path": str(self.model_path) if self.model_path else None,
            "metadata": dict(self.model_metadata),
            "error": self.model_error,
        }

    def load_model(self, model_path: str | Path) -> bool:
        """Load a trusted local model artifact, returning whether it succeeded.

        WARNING: artifacts use pickle. Never load an artifact obtained from an
        untrusted source; pickle deserialization can execute arbitrary code.
        Failures are reflected in ``get_model_status`` and enable the explicit
        heuristic fallback rather than pretending that ML is active.
        """

        self.model_path = Path(model_path).expanduser()
        self._pipeline = None
        self.model_metadata = {}
        self.model_error = None
        self.model_status = "unavailable"
        self.backend = "heuristic"

        try:
            # Imported lazily so heuristic scanning does not require sklearn.
            from .model_trainer import load_model_artifact

            artifact = load_model_artifact(self.model_path)
            self._pipeline = artifact["pipeline"]
            self.model_metadata = dict(artifact["metadata"])
            self.model_status = "loaded"
            self.backend = "tfidf_random_forest"
            return True
        except Exception as exc:
            # Paths and exception types are safe diagnostics; candidate text is
            # never involved in model loading or included in this message.
            self.model_error = f"{type(exc).__name__}: {exc}"
            logger.warning(
                "ML model unavailable; using heuristic fallback (%s)",
                type(exc).__name__,
            )
            return False

    def _shannon_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string."""

        if not text:
            return 0.0
        freq: dict[str, int] = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1
        entropy = 0.0
        length = len(text)
        for count in freq.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        return round(entropy, 4)

    def _has_secret_keyword(self, text: str, context: str = "") -> bool:
        """Check if text contains secret-related keywords."""

        combined = f"{text} {context}".lower()
        return any(keyword in combined for keyword in self.SECRET_KEYWORDS)

    def _looks_like_secret(self, text: str, context: str = "") -> tuple[bool, float]:
        """Apply entropy/keyword heuristics; never used by a loaded model."""

        if not text or len(text) < self.min_length:
            return False, 0.0

        entropy = self._shannon_entropy(text)
        has_keyword = self._has_secret_keyword(text, context)

        if entropy >= self.entropy_threshold and has_keyword:
            confidence = min(0.95, 0.6 + (entropy - 3.0) * 0.1)
            return True, round(confidence, 4)

        if entropy >= 4.5:
            confidence = min(0.85, 0.5 + (entropy - 4.0) * 0.1)
            return True, round(confidence, 4)

        if has_keyword and entropy >= 3.0:
            confidence = min(0.75, 0.4 + (entropy - 3.0) * 0.1)
            return True, round(confidence, 4)

        return False, 0.0

    def _extract_candidates(self, text: str) -> list[_Candidate]:
        """Extract unique spans, then aggregate repeated token/context pairs."""

        by_span: dict[tuple[int, int], _Candidate] = {}
        for pattern in self._CANDIDATE_PATTERNS:
            for match in pattern.finditer(text):
                token = match.group(1)
                if len(token) < self.min_length:
                    continue
                start, end = match.span(1)
                if (start, end) in by_span:
                    continue

                line_start = text.rfind("\n", 0, start) + 1
                line_end = text.find("\n", end)
                if line_end == -1:
                    line_end = len(text)
                context = text[line_start:line_end].strip()
                # Bound feature size for generated/minified files.
                if len(context) > 240:
                    relative_start = start - line_start
                    context_start = max(0, relative_start - 100)
                    context = context[context_start:context_start + 240]
                by_span[(start, end)] = _Candidate(token, context, start)

        aggregated: dict[tuple[str, str], _Candidate] = {}
        for candidate in sorted(by_span.values(), key=lambda item: item.start):
            key = (candidate.token, candidate.context)
            if key in aggregated:
                aggregated[key].match_count += 1
            else:
                aggregated[key] = candidate
        return list(aggregated.values())

    @staticmethod
    def _redact(token: str) -> str:
        if len(token) <= 12:
            return "***REDACTED***"
        return f"{token[:4]}****{token[-4:]}"

    @staticmethod
    def _confidence_threshold(value: float | None, model_loaded: bool) -> float:
        if value is None:
            return 0.5 if model_loaded else 0.0
        try:
            threshold = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("min_confidence must be a finite number") from exc
        if not math.isfinite(threshold):
            raise ValueError("min_confidence must be a finite number")
        # Legacy main.py passes an entropy threshold (often 3.5). Treat that
        # literally as an impossible confidence gate rather than crashing the
        # scan; values below zero likewise admit every positively classified
        # candidate. Normal callers should use a probability between 0 and 1.
        return threshold

    def _positive_class_index(self, classes: list[Any]) -> int:
        positive_class = self.model_metadata.get("positive_class", 1)
        for index, label in enumerate(classes):
            if label == positive_class or str(label) == str(positive_class):
                return index
        raise ValueError("Model metadata positive_class is absent from classifier classes")

    def _predict_positive_probabilities(self, documents: list[str]) -> list[float]:
        """Run actual pipeline inference; never substitute heuristic scores."""

        if not documents:
            return []
        if self._pipeline is None:
            raise RuntimeError("No trained model is loaded")
        try:
            probabilities = self._pipeline.predict_proba(documents)
            classifier = self._pipeline.named_steps["classifier"]
            positive_index = self._positive_class_index(list(classifier.classes_))
            return [round(float(row[positive_index]), 6) for row in probabilities]
        except Exception as exc:
            # A loaded-but-broken model must not silently turn into heuristics.
            raise RuntimeError(
                "TF-IDF + Random Forest inference failed; heuristic fallback was not used"
            ) from exc

    def scan_text(
        self,
        text: str,
        file_path: str,
        file_url: str = "",
        min_confidence: float | None = None,
    ) -> list[dict[str, Any]]:
        """Scan text and return redacted candidate findings.

        With a loaded model, the default confidence threshold is 0.5. The
        heuristic fallback retains its historical behavior when the threshold
        is omitted. Raw candidate values are not included in returned findings.
        """

        if not text:
            return []
        threshold = self._confidence_threshold(min_confidence, self.model_loaded)
        candidates = self._extract_candidates(text)
        if not candidates:
            return []

        model_scores: list[float] = []
        if self.model_loaded:
            model_scores = self._predict_positive_probabilities(
                [candidate.model_input for candidate in candidates]
            )

        findings: list[dict[str, Any]] = []
        for index, candidate in enumerate(candidates):
            if self.model_loaded:
                is_secret = True
                confidence = model_scores[index]
            else:
                is_secret, confidence = self._looks_like_secret(
                    candidate.token, candidate.context
                )
            if not is_secret or confidence < threshold:
                continue

            findings.append({
                "rule_id": "ML-001",
                "rule_name": "ML Detected Secret",
                "category": "ml_detected_secret",
                "severity": "high" if confidence >= 0.8 else "medium",
                "confidence": confidence,
                "evidence_redacted": self._redact(candidate.token),
                "match_count": candidate.match_count,
                "file_path": file_path,
                "file_url": file_url,
                "ml_score": confidence,
                "ml_confidence": confidence,
                "combined_confidence": confidence,
                "combined_score": confidence,
                "entity_type": "unknown_secret",
                "source": "ml_detector",
                "ml_backend": self.backend,
                "model_status": self.model_status,
                "entropy": self._shannon_entropy(candidate.token),
            })
        return findings

    @staticmethod
    def _base_confidence(finding: dict[str, Any]) -> float:
        try:
            value = float(finding.get("confidence", 0.5) or 0.5)
        except (TypeError, ValueError):
            return 0.5
        if not math.isfinite(value):
            return 0.5
        return min(1.0, max(0.0, value))

    def scan_with_ml(
        self,
        text: str,
        file_path: str,
        regex_findings: list[dict[str, Any]] | None = None,
        min_confidence: float = 0.7,
    ) -> list[dict[str, Any]]:
        """Combine gated candidate detections with every regex finding.

        ``min_confidence`` filters new ML/heuristic candidates only. Regex
        findings are copied, enriched, and retained even when unconfirmed or
        below that threshold. Input dictionaries are not mutated.
        """

        threshold = self._confidence_threshold(min_confidence, self.model_loaded)
        findings = self.scan_text(
            text, file_path, min_confidence=threshold
        )
        regex_items = list(regex_findings or [])
        evidence_values = [
            str(
                finding.get("raw_match")
                or finding.get("evidence_redacted")
                or finding.get("evidence")
                or ""
            )
            for finding in regex_items
        ]

        model_scores: list[float] = []
        if self.model_loaded:
            model_scores = self._predict_positive_probabilities(evidence_values)

        for index, original in enumerate(regex_items):
            finding = dict(original)
            evidence = evidence_values[index]
            if self.model_loaded:
                ml_confidence = model_scores[index]
                heuristic_confirmed = True
            else:
                heuristic_confirmed, ml_confidence = self._looks_like_secret(
                    evidence, ""
                )
            ml_is_secret = heuristic_confirmed and ml_confidence >= threshold
            finding["ml_confidence"] = round(ml_confidence, 4)
            finding["ml_is_secret"] = ml_is_secret
            finding["ml_backend"] = self.backend

            if ml_is_secret:
                combined = (self._base_confidence(finding) + ml_confidence) / 2
                finding["combined_confidence"] = round(combined, 4)
                finding["combined_score"] = round(combined, 4)
                if ml_confidence > 0.8:
                    if finding.get("severity") == "medium":
                        finding["severity"] = "high"
                    elif finding.get("severity") == "low":
                        finding["severity"] = "medium"

            # Deliberately append regardless of score or ML confirmation.
            findings.append(finding)

        return findings


def quick_ml_scan(
    text: str,
    file_path: str,
    entropy_threshold: float = 3.5,
    model_path: str | Path | None = None,
    min_confidence: float | None = None,
) -> list[dict[str, Any]]:
    """Quick scan using an optional trusted local model or the fallback."""

    detector = MLSecretDetector(
        entropy_threshold=entropy_threshold, model_path=model_path
    )
    return detector.scan_text(
        text, file_path, min_confidence=min_confidence
    )
