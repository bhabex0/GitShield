"""Train trusted local TF-IDF + Random Forest secret candidate models.

Input rows contain a text/candidate field and a binary label. JSON arrays,
JSONL/NDJSON, and CSV are supported. An optional ``context`` field is appended
to the text in the same format used by :mod:`scanner.ml_detector`.

SECURITY: model artifacts are Python pickles. Save and load only trusted local
files; unpickling an untrusted artifact can execute arbitrary code.
"""

import argparse
import csv
import hashlib
import json
import os
import pickle
import tempfile
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


MODEL_FORMAT = "gitshield.tfidf_random_forest"
MODEL_FORMAT_VERSION = 1
MODEL_BACKEND = "tfidf_random_forest"
TRUSTED_PICKLE_WARNING = (
    "ML model artifacts use Python pickle and can execute arbitrary code when "
    "loaded. Only load model files from a trusted local source."
)


def _read_records(
    data_path: str | Path,
) -> tuple[Path, list[dict[str, Any]]]:
    path = Path(data_path)
    suffix = path.suffix.lower()

    if suffix == ".json":
        with path.open("r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict):
            for key in ("samples", "data", "records"):
                if key in payload:
                    payload = payload[key]
                    break
            else:
                payload = [payload]
        if not isinstance(payload, list):
            raise ValueError(
                "JSON training data must be a row array or contain samples/data/records")
        records = payload
    elif suffix in (".jsonl", ".ndjson"):
        records = []
        with path.open("r", encoding="utf-8-sig") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSONL record at line {line_number}") from exc
    elif suffix == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            records = list(csv.DictReader(handle))
    else:
        raise ValueError("Training data must use .json, .jsonl, .ndjson, or .csv")

    if not records:
        raise ValueError("Training data contains no labeled rows")
    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise ValueError(f"Training row {index} must be an object/mapping")
    return path, records


def _row_value(
    row: dict[str, Any],
    field: str,
    default_field: str,
    aliases: Sequence[str],
) -> Any:
    if field in row:
        return row[field]
    if field == default_field:
        for alias in aliases:
            if alias in row:
                return row[alias]
    return None


def _normalise_label(value: Any, row_number: int) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)) and value in (0, 1):
        return int(value)

    normalised = str(value).strip().lower() if value is not None else ""
    positive = {"1", "1.0", "true", "yes", "y", "secret", "positive"}
    negative = {
        "0", "0.0", "false", "no", "n", "benign", "negative",
        "not_secret", "non_secret", "non-secret",
    }
    if normalised in positive:
        return 1
    if normalised in negative:
        return 0
    raise ValueError(
        f"Training row {row_number} has an invalid label; expected binary secret/benign"
    )


def load_labeled_data(
    data_path: str | Path,
    text_field: str = "text",
    label_field: str = "label",
) -> tuple[list[str], list[int]]:
    """Load JSON/JSONL/CSV rows without importing or requiring sklearn.

    Default text aliases are ``content``, ``candidate``, ``token``, and
    ``value``. Default label aliases are ``is_secret``, ``target``, and ``y``.
    Explicit field names disable aliases. No row values are included in errors.
    """

    _, records = _read_records(data_path)
    documents: list[str] = []
    labels: list[int] = []
    for row_number, row in enumerate(records, start=1):
        raw_text = _row_value(
            row, text_field, "text", ("content", "candidate", "token", "value")
        )
        raw_label = _row_value(
            row, label_field, "label", ("is_secret", "target", "y")
        )
        if raw_text is None or not str(raw_text).strip():
            raise ValueError(f"Training row {row_number} has no text value")
        if raw_label is None:
            raise ValueError(f"Training row {row_number} has no label")

        text = str(raw_text).strip()
        context_value = row.get("context", "")
        context = str(context_value).strip() if context_value is not None else ""
        documents.append(f"{text}\n{context}" if context else text)
        labels.append(_normalise_label(raw_label, row_number))

    if len(set(labels)) != 2:
        raise ValueError("Training data must contain both secret and benign examples")
    return documents, labels


def _validate_pipeline(pipeline: Any) -> None:
    steps = getattr(pipeline, "named_steps", None)
    if not isinstance(steps, dict) or not {"tfidf", "classifier"}.issubset(steps):
        raise ValueError("Artifact pipeline must contain tfidf and classifier steps")
    if not callable(getattr(pipeline, "predict_proba", None)):
        raise ValueError("Artifact classifier must support predict_proba")


def save_model_artifact(
    pipeline: Any,
    model_path: str | Path,
    metadata: dict[str, Any],
) -> Path:
    """Atomically save a pipeline and metadata as a trusted local pickle.

    This function does not make an untrusted pipeline safe. Only save/load
    artifacts whose origin and contents are trusted.
    """

    _validate_pipeline(pipeline)
    path = Path(model_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "format": MODEL_FORMAT,
        "format_version": MODEL_FORMAT_VERSION,
        "pipeline": pipeline,
        "metadata": dict(metadata),
    }

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            pickle.dump(artifact, handle, protocol=pickle.HIGHEST_PROTOCOL)
        temporary_path.replace(path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    return path


def load_model_artifact(model_path: str | Path) -> dict[str, Any]:
    """Load and validate a trusted local pipeline artifact and its metadata.

    WARNING: pickle loading can execute arbitrary code. Never call this on an
    untrusted or remotely supplied model file.
    """

    warnings.warn(TRUSTED_PICKLE_WARNING, UserWarning, stacklevel=2)
    path = Path(model_path).expanduser()
    with path.open("rb") as handle:
        artifact = pickle.load(handle)

    if not isinstance(artifact, dict):
        raise ValueError("Invalid model artifact: expected a mapping")
    if artifact.get("format") != MODEL_FORMAT:
        raise ValueError("Invalid model artifact format")
    if artifact.get("format_version") != MODEL_FORMAT_VERSION:
        raise ValueError("Unsupported model artifact version")
    metadata = artifact.get("metadata")
    if not isinstance(metadata, dict) or metadata.get("backend") != MODEL_BACKEND:
        raise ValueError("Invalid or missing model metadata")
    _validate_pipeline(artifact.get("pipeline"))
    return artifact


def train(
    data_path: str | Path,
    model_path: str | Path,
    *,
    random_state: int = 42,
    n_estimators: int = 100,
    max_features: int | None = 20_000,
    text_field: str = "text",
    label_field: str = "label",
) -> dict[str, Any]:
    """Train and save a deterministic TF-IDF + Random Forest pipeline.

    ``random_state`` and single-threaded forest training make fitting and
    inference reproducible. The returned metadata is also embedded in the
    artifact. This function imports sklearn lazily so the rest of the scanner
    remains usable without the optional dependency.
    """

    if n_estimators < 1:
        raise ValueError("n_estimators must be at least 1")
    if max_features is not None and max_features < 1:
        raise ValueError("max_features must be positive or None")

    try:
        import sklearn
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.pipeline import Pipeline
    except ImportError as exc:
        raise ImportError(
            "Training requires the optional 'scikit-learn' package"
        ) from exc

    source_path = Path(data_path)
    documents, labels = load_labeled_data(
        source_path, text_field=text_field, label_field=label_field
    )
    pipeline = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                lowercase=True,
                min_df=1,
                max_features=max_features,
                sublinear_tf=True,
                strip_accents="unicode",
            ),
        ),
        (
            "classifier",
            RandomForestClassifier(
                n_estimators=n_estimators,
                random_state=random_state,
                n_jobs=1,
                class_weight="balanced",
            ),
        ),
    ])
    pipeline.fit(documents, labels)

    predictions = list(pipeline.predict(documents))
    correct = sum(int(prediction == label) for prediction, label in zip(predictions, labels))
    positive_samples = sum(labels)
    metadata: dict[str, Any] = {
        "backend": MODEL_BACKEND,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "training_samples": len(documents),
        "positive_samples": positive_samples,
        "negative_samples": len(labels) - positive_samples,
        "positive_class": 1,
        "classes": [0, 1],
        "random_state": random_state,
        "n_estimators": n_estimators,
        "training_accuracy": correct / len(labels),
        "training_data_sha256": hashlib.sha256(source_path.read_bytes()).hexdigest(),
        "vectorizer": {
            "type": "TfidfVectorizer",
            "analyzer": "char_wb",
            "ngram_range": [3, 5],
            "max_features": max_features,
            "sublinear_tf": True,
        },
        "classifier": {
            "type": "RandomForestClassifier",
            "n_estimators": n_estimators,
            "random_state": random_state,
            "n_jobs": 1,
        },
        # Never include source rows or candidate values in model metadata.
        "text_field": text_field,
        "label_field": label_field,
    }
    save_model_artifact(pipeline, model_path, metadata)
    return metadata


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Train a TF-IDF + Random Forest secret candidate model.",
        epilog=TRUSTED_PICKLE_WARNING,
    )
    parser.add_argument("data_path", help="Labeled .json, .jsonl, .ndjson, or .csv data")
    parser.add_argument("model_path", help="Destination for the trusted local model pickle")
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--n-estimators", type=int, default=100)
    parser.add_argument("--max-features", type=int, default=20_000)
    parser.add_argument("--text-field", default="text")
    parser.add_argument("--label-field", default="label")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Only non-sensitive metadata is printed."""

    args = build_argument_parser().parse_args(argv)
    metadata = train(
        args.data_path,
        args.model_path,
        random_state=args.random_state,
        n_estimators=args.n_estimators,
        max_features=args.max_features,
        text_field=args.text_field,
        label_field=args.label_field,
    )
    print(json.dumps(metadata, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
