"""Detection engine - orchestrates multiple detectors."""
from typing import List

from gitshield.core.config import config
from gitshield.detectors import Detector, Finding
from gitshield.detectors.entropy_detector import EntropyDetector
from gitshield.detectors.regex_detector import RegexDetector


class DetectionEngine:
    """Orchestrates multiple secret detectors using plugin/strategy pattern."""

    def __init__(self, detectors: list = None) -> None:
        self.detectors: List[Detector] = detectors or self._default_detectors()

    def _default_detectors(self) -> List[Detector]:
        detectors = []
        if config.enable_regex_detector:
            detectors.append(RegexDetector(enabled=True))
        if config.enable_entropy_detector:
            detectors.append(EntropyDetector(
                threshold=config.entropy_threshold,
                min_length=config.min_secret_length,
                enabled=True,
            ))
        return detectors

    def add_detector(self, detector: Detector) -> None:
        self.detectors.append(detector)

    def remove_detector(self, name: str) -> bool:
        for i, d in enumerate(self.detectors):
            if d.name == name:
                self.detectors.pop(i)
                return True
        return False

    def get_detector(self, name: str) -> Detector:
        for d in self.detectors:
            if d.name == name:
                return d
        raise ValueError("Detector '%s' not found" % name)

    def detect_all(
            self,
            content: str,
            file_path: str,
            repo_name: str = "",
            **kwargs) -> List[Finding]:
        """Run all enabled detectors and return merged, deduplicated findings."""
        all_findings: List[Finding] = []
        for detector in self.detectors:
            if not detector.enabled:
                continue
            try:
                findings = detector.detect(content, file_path, repo_name, **kwargs)
                all_findings.extend(findings)
            except Exception as e:
                print("Detector %s failed: %s" % (detector.name, e))
        return self._deduplicate(all_findings)

    def _deduplicate(self, findings: List[Finding]) -> List[Finding]:
        seen = {}
        for f in findings:
            fp = f.id
            if fp in seen:
                existing = seen[fp]
                existing.match_count += f.match_count
                existing.confidence_score = max(existing.confidence_score, f.confidence_score)
            else:
                seen[fp] = f
        return list(seen.values())

    def rank_findings(self, findings: List[Finding]) -> List[Finding]:
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        return sorted(
            findings,
            key=lambda f: (severity_order.get(f.severity, 0), f.confidence_score),
            reverse=True,
        )
