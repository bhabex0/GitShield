"""Unit tests for heuristic and trained secret-candidate detection."""

import csv
import json

import pytest

from scanner.ml_detector import MLSecretDetector, quick_ml_scan
from scanner.model_trainer import load_labeled_data, train


SYNTHETIC_POSITIVE = "Zq9vLm2Xr8Tyu4Qp7W"
POSITIVE_TOKENS = [
    SYNTHETIC_POSITIVE,
    "Kd3Qb8Ns6Vj2Wp9Lx5",
    "Rm7Xc4Tp9Qv2Lz8K6s",
    "Vt5Nq8Wm3Kr7Yp2X9c",
    "Pb6Js2Qx9Lm4Tv8R3k",
    "Wn8Kp4Vx7Qm2Js6T9r",
    "Yc4Rt9Nb3Lx7Qv5M2p",
    "Jm6Vq2Ks8Xp4Tn9W3r",
]
NEGATIVE_TOKENS = [
    "ordinaryvalue",
    "simplesetting",
    "publicmessage",
    "documentation",
    "samplecontent",
    "normalusername",
    "readonlyconfig",
    "standardoutput",
]


def _training_rows() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for token in POSITIVE_TOKENS:
        rows.append({
            "text": token,
            "context": f'api_key = "{token}"',
            "label": "secret",
        })
    for token in NEGATIVE_TOKENS:
        rows.append({
            "text": token,
            "context": f'message = "{token}"',
            "label": "benign",
        })
    return rows


def _train_tiny_model(tmp_path):
    data_path = tmp_path / "synthetic.jsonl"
    data_path.write_text(
        "".join(json.dumps(row) + "\n" for row in _training_rows()),
        encoding="utf-8",
    )
    model_path = tmp_path / "model.pkl"
    metadata = train(
        data_path,
        model_path,
        random_state=13,
        n_estimators=24,
        max_features=1_000,
    )
    return data_path, model_path, metadata


def test_heuristic_backend_and_redacted_scan():
    detector = MLSecretDetector(entropy_threshold=3.5)

    assert detector.backend == "heuristic"
    assert detector.model_status == "not_configured"
    assert not detector.model_loaded
    assert detector.get_model_status()["status"] == "not_configured"

    findings = detector.scan_text(
        f'password = "{SYNTHETIC_POSITIVE}"',
        "config/example.env",
        "https://example.invalid/config/example.env",
    )

    assert findings
    finding = findings[0]
    assert finding["ml_backend"] == "heuristic"
    assert finding["model_status"] == "not_configured"
    assert finding["file_url"] == "https://example.invalid/config/example.env"
    assert SYNTHETIC_POSITIVE not in finding["evidence_redacted"]
    assert "****" in finding["evidence_redacted"]
    assert "raw_match" not in finding


def test_heuristic_benign_text_and_quick_scan():
    text = 'message = "ordinaryvalue"'

    assert MLSecretDetector().scan_text(text, "README.txt") == []
    assert quick_ml_scan(text, "README.txt") == []


def test_unavailable_model_is_honest_and_uses_fallback(tmp_path):
    missing_path = tmp_path / "missing.pkl"

    with pytest.warns(UserWarning, match="trusted local source"):
        detector = MLSecretDetector(model_path=missing_path)

    status = detector.get_model_status()
    assert detector.backend == "heuristic"
    assert detector.model_status == "unavailable"
    assert not detector.model_loaded
    assert status["model_path"] == str(missing_path)
    assert status["error"]
    assert detector.scan_text(
        f'password = "{SYNTHETIC_POSITIVE}"', "example.env"
    )


@pytest.mark.parametrize("min_confidence", [1.0, 3.5])
def test_min_confidence_gates_candidates_but_never_drops_regex(min_confidence):
    detector = MLSecretDetector()
    regex_finding = {
        "rule_id": "REGEX-001",
        "rule_name": "Synthetic regex",
        "severity": "low",
        "confidence": 0.9,
        "evidence_redacted": "****",
        "file_path": "example.env",
    }
    original = dict(regex_finding)

    findings = detector.scan_with_ml(
        f'password = "{SYNTHETIC_POSITIVE}"',
        "example.env",
        regex_findings=[regex_finding],
        min_confidence=min_confidence,
    )

    assert [finding["rule_id"] for finding in findings] == ["REGEX-001"]
    assert findings[0]["ml_is_secret"] is False
    assert regex_finding == original


def test_all_unconfirmed_regex_findings_are_preserved():
    regex_findings = [
        {"rule_id": "REGEX-LOW", "evidence_redacted": "abcd****"},
        {"rule_id": "REGEX-NO-EVIDENCE", "severity": "medium"},
    ]

    findings = MLSecretDetector().scan_with_ml(
        'message = "ordinaryvalue"',
        "example.txt",
        regex_findings=regex_findings,
        min_confidence=0.99,
    )

    assert [finding["rule_id"] for finding in findings] == [
        "REGEX-LOW", "REGEX-NO-EVIDENCE"
    ]
    assert all(finding["ml_backend"] == "heuristic" for finding in findings)


def test_json_jsonl_and_csv_labeled_data_loaders(tmp_path):
    rows = [
        {"text": "synthetictoken", "label": 1},
        {"text": "ordinaryvalue", "label": 0},
    ]
    json_path = tmp_path / "rows.json"
    json_path.write_text(json.dumps(rows), encoding="utf-8")

    jsonl_path = tmp_path / "rows.jsonl"
    jsonl_path.write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )

    csv_path = tmp_path / "rows.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["text", "label"])
        writer.writeheader()
        writer.writerows(rows)

    for path in (json_path, jsonl_path, csv_path):
        documents, labels = load_labeled_data(path)
        assert documents == ["synthetictoken", "ordinaryvalue"]
        assert labels == [1, 0]


def test_tfidf_random_forest_train_reload_inference_and_determinism(
    tmp_path, monkeypatch
):
    pytest.importorskip("sklearn")
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction.text import TfidfVectorizer

    data_path, model_path, metadata = _train_tiny_model(tmp_path)
    assert model_path.is_file()
    assert metadata["backend"] == "tfidf_random_forest"
    assert metadata["training_samples"] == 16
    assert metadata["positive_samples"] == 8
    assert metadata["negative_samples"] == 8
    assert SYNTHETIC_POSITIVE not in json.dumps(metadata)

    with pytest.warns(UserWarning, match="trusted local source"):
        detector = MLSecretDetector(model_path=model_path)
    assert detector.model_loaded
    assert detector.backend == "tfidf_random_forest"
    assert detector.model_status == "loaded"
    assert detector.model_metadata["training_samples"] == 16
    assert isinstance(
        detector._pipeline.named_steps["tfidf"], TfidfVectorizer
    )
    assert isinstance(
        detector._pipeline.named_steps["classifier"], RandomForestClassifier
    )

    def heuristic_must_not_run(*args, **kwargs):
        raise AssertionError("A loaded model must not use heuristic scoring")

    monkeypatch.setattr(detector, "_looks_like_secret", heuristic_must_not_run)
    positive_text = f'api_key = "{SYNTHETIC_POSITIVE}"'
    negative_text = 'message = "ordinaryvalue"'
    positive = detector.scan_text(positive_text, "synthetic.env")
    negative = detector.scan_text(negative_text, "synthetic.txt")

    assert len(positive) == 1
    assert positive[0]["ml_score"] >= 0.5
    assert positive[0]["ml_backend"] == "tfidf_random_forest"
    assert positive[0]["model_status"] == "loaded"
    assert SYNTHETIC_POSITIVE not in positive[0]["evidence_redacted"]
    assert "raw_match" not in positive[0]
    assert negative == []

    second_model_path = tmp_path / "model-second.pkl"
    train(
        data_path,
        second_model_path,
        random_state=13,
        n_estimators=24,
        max_features=1_000,
    )
    with pytest.warns(UserWarning, match="trusted local source"):
        second_detector = MLSecretDetector(model_path=second_model_path)
    second_positive = second_detector.scan_text(positive_text, "synthetic.env")
    second_negative = second_detector.scan_text(negative_text, "synthetic.txt")
    assert second_positive[0]["ml_score"] == positive[0]["ml_score"]
    assert second_negative == negative


def test_model_min_confidence_gates_ml_candidate_and_preserves_regex(
    tmp_path, monkeypatch
):
    pytest.importorskip("sklearn")
    _, model_path, _ = _train_tiny_model(tmp_path)
    with pytest.warns(UserWarning, match="trusted local source"):
        detector = MLSecretDetector(model_path=model_path)

    # Actual training/reloading/inference is covered above. Fix this score to
    # exercise the gate boundary independently of forest probabilities.
    monkeypatch.setattr(
        detector,
        "_predict_positive_probabilities",
        lambda documents: [0.42 for _ in documents],
    )
    regex_finding = {
        "rule_id": "REGEX-KEEP",
        "evidence_redacted": "****",
        "confidence": 0.8,
    }
    findings = detector.scan_with_ml(
        f'api_key = "{SYNTHETIC_POSITIVE}"',
        "synthetic.env",
        regex_findings=[regex_finding],
        min_confidence=0.7,
    )

    assert [finding["rule_id"] for finding in findings] == ["REGEX-KEEP"]
    assert findings[0]["ml_confidence"] == 0.42
    assert findings[0]["ml_is_secret"] is False
    assert findings[0]["ml_backend"] == "tfidf_random_forest"
