"""Fit and compare the two AI-v1 pipelines on the original development splits."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
from time import perf_counter
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve
from sklearn.pipeline import Pipeline

from src.data_loader import DatasetError, load_dataset
from src.detector import URLRuleDetector
from src.evaluate import compute_metrics
from src.rules import PROJECT_ROOT
from src_ml.model import RuleFeatures


SEED = 20261128


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def choose_threshold(labels: np.ndarray, scores: np.ndarray, max_fp: int) -> float:
    """Maximize validation TP, preferring fewer FP at tied TP."""
    fpr, recall, thresholds = roc_curve(labels, scores, drop_intermediate=False)
    fp = np.rint(fpr * np.count_nonzero(labels == 0)).astype(int)
    eligible = np.flatnonzero(fp <= max_fp)
    # roc_curve orders thresholds from highest to lowest.
    best = max(eligible, key=lambda i: (recall[i], -fp[i]))
    threshold = thresholds[best]
    if not np.isfinite(threshold):
        threshold = np.nextafter(np.max(scores), np.inf)
    return float(threshold)


def homepage_shaped(url: str) -> bool:
    parsed = urlsplit(url)
    return (
        parsed.scheme.lower() == "https"
        and parsed.path in ("", "/")
        and not parsed.query
        and not parsed.fragment
    )


def validation_result(
    labels: np.ndarray, predictions: np.ndarray, homepage_phishing: np.ndarray
) -> dict:
    metrics = compute_metrics(labels.tolist(), predictions.tolist())
    subset_size = int(homepage_phishing.sum())
    subset_tp = int(predictions[homepage_phishing].sum())
    return {
        **metrics,
        "homepage_shaped_phishing": {
            "n": subset_size,
            "tp": subset_tp,
            "recall": subset_tp / subset_size if subset_size else None,
        },
    }


def fit_family(
    name, transformer, classifier_factory, configs, train_urls, train_labels,
    val_urls, val_labels, homepage_phishing, max_fp, output,
):
    x_train = transformer.fit_transform(train_urls)
    x_val = transformer.transform(val_urls)

    candidates = []
    best = None
    for parameters in configs:
        classifier = classifier_factory(**parameters)
        classifier.fit(x_train, train_labels)
        scores = classifier.predict_proba(x_val)[:, list(classifier.classes_).index(1)]
        threshold = choose_threshold(val_labels, scores, max_fp)
        predictions = (scores >= threshold).astype(int)
        metrics = validation_result(val_labels, predictions, homepage_phishing)
        candidate = {"parameters": parameters, "threshold": threshold, "validation": metrics}
        candidates.append(candidate)
        rank = (metrics["tp"], -metrics["fp"])
        # Configs are ordered from simpler to more flexible for exact ties.
        if best is None or rank > best[0]:
            best = (rank, candidate, classifier, scores, predictions)

    _, selected, classifier, scores, predictions = best
    model_path = output / f"{name}.joblib"
    predictions_path = output / f"val_predictions_{name}.csv"
    pipeline = Pipeline([("features", transformer), ("classifier", classifier)])
    joblib.dump(
        {"pipeline": pipeline, "threshold": selected["threshold"], "method": name},
        model_path,
        compress=3,
    )
    pd.DataFrame({"url": val_urls, "pred_label": predictions, "score": scores}).to_csv(
        predictions_path, index=False
    )
    print(
        f"{name}: TP={selected['validation']['tp']} FP={selected['validation']['fp']} "
        f"F1={selected['validation']['f1']:.4f}",
        flush=True,
    )
    return {
        **selected,
        "candidates": candidates,
        "model": model_path.name,
        "model_sha256": sha256(model_path),
        "predictions": predictions_path.name,
        "predictions_sha256": sha256(predictions_path),
    }


def run_training(train_path: Path, val_path: Path, output: Path, max_fp: int) -> dict:
    if output.exists():
        raise ValueError(f"Output already exists: {output}. Use a new run directory.")
    train = load_dataset(train_path)
    val = load_dataset(val_path)
    for name, frame in (("train", train), ("val", val)):
        if set(frame["label"]) != {0, 1} or not frame["url"].is_unique:
            raise DatasetError(f"{name} must contain both classes and unique URLs.")
    if set(train["url"]) & set(val["url"]):
        raise DatasetError("Training and validation URLs overlap.")
    if not 0 <= max_fp <= int(val["label"].eq(0).sum()):
        raise ValueError("The false positive budget must be within the validation normal count.")

    train_urls, val_urls = train["url"].tolist(), val["url"].tolist()
    train_labels, val_labels = train["label"].to_numpy(), val["label"].to_numpy()
    homepage_phishing = (val_labels == 1) & np.array([homepage_shaped(url) for url in val_urls])
    print(f"Read {len(train)} training and {len(val)} validation URLs.", flush=True)
    output.parent.mkdir(parents=True, exist_ok=True)

    with TemporaryDirectory(prefix=".ai-v1-", dir=output.parent) as temp:
        result_dir = Path(temp) / "run"
        result_dir.mkdir()
        models = {}
        started = perf_counter()
        models["random_forest"] = fit_family(
            "random_forest", RuleFeatures(),
            lambda **params: RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=1, **params),
            [
                {"max_depth": depth, "min_samples_leaf": leaf}
                for depth in (6, 12, None) for leaf in (8, 3)
            ],
            train_urls, train_labels, val_urls, val_labels, homepage_phishing, max_fp, result_dir,
        )
        models["random_forest"]["fixed_parameters"] = {"n_estimators": 200, "random_state": SEED}
        models["random_forest"]["elapsed_seconds"] = round(perf_counter() - started, 3)
        started = perf_counter()
        models["logistic_regression"] = fit_family(
            "logistic_regression",
            TfidfVectorizer(analyzer="char", ngram_range=(2, 5), lowercase=True, min_df=2),
            lambda **params: LogisticRegression(solver="liblinear", max_iter=1000, random_state=SEED, **params),
            [{"C": c} for c in (0.25, 1.0, 4.0)],
            train_urls, train_labels, val_urls, val_labels, homepage_phishing, max_fp, result_dir,
        )
        models["logistic_regression"]["fixed_parameters"] = {
            "tfidf": {"analyzer": "char", "ngram_range": [2, 5], "lowercase": True, "min_df": 2},
            "solver": "liblinear", "max_iter": 1000, "random_state": SEED,
        }
        models["logistic_regression"]["elapsed_seconds"] = round(perf_counter() - started, 3)

        detector = URLRuleDetector()
        baseline_predictions = np.array(
            [int(detector.detect(url)["label"] == "phishing") for url in val_urls]
        )
        manifest = {
            "run": "AI-v1",
            "seed": SEED,
            "data": {
                "train": {"name": train_path.name, "rows": len(train), "sha256": sha256(train_path)},
                "validation": {"name": val_path.name, "rows": len(val), "sha256": sha256(val_path)},
            },
            "max_validation_false_positives": max_fp,
            "environment": {
                "python": platform.python_version(),
                "scikit_learn": sklearn.__version__,
                "pandas": pd.__version__,
                "numpy": np.__version__,
                "os": platform.system(),
                "architecture": platform.machine(),
            },
            "feature_code_and_config_sha256": {
                str(path.relative_to(PROJECT_ROOT)): sha256(path)
                for path in (
                    PROJECT_ROOT / "src" / "features.py",
                    PROJECT_ROOT / "src" / "detector.py",
                    PROJECT_ROOT / "src_ml" / "model.py",
                    *sorted((PROJECT_ROOT / "config").glob("*.txt")),
                    detector.config_path,
                )
            },
            "rule_v1": {
                "threshold": detector.threshold,
                "validation": validation_result(val_labels, baseline_predictions, homepage_phishing),
            },
            "models": models,
        }
        (result_dir / "run_metrics.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        result_dir.rename(output)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, required=True)
    parser.add_argument("--val", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-fp", type=int, default=6)
    args = parser.parse_args()
    try:
        run_training(args.train, args.val, args.output_dir, args.max_fp)
    except (DatasetError, FileExistsError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
