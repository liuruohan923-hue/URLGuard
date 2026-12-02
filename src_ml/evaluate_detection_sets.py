"""Score saved URLGuard versions on the three dashboard cohorts."""

from __future__ import annotations

import argparse
import json
import re
from itertools import product
from math import isfinite
from pathlib import Path
from urllib.parse import unquote, urlsplit

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import roc_curve

from src.data_loader import load_dataset
from src.detector import URLRuleDetector
from src.rule_v2 import RuleV2Detector
from src.rules import PROJECT_ROOT
from src_ml.hybrid_v3 import AI_HIGH_CANDIDATES, RULE_HIGH_CANDIDATES, classify, counts
from src_ml.model import phishing_scores
from src_ml.train import homepage_shaped, sha256
from src_ml.train_v2 import checked_file


LOGIN_MARKER = re.compile(r"(?<![a-z0-9])(?:login|log-in|signin|sign-in|sso|logon|log-on)(?![a-z0-9])", re.I)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def phishing_shape(url: str) -> str:
    parts = urlsplit(url)
    first_label = (parts.hostname or "").split(".", 1)[0]
    if LOGIN_MARKER.search(unquote(first_label + " " + parts.path)):
        return "login_like"
    if homepage_shaped(url):
        return "homepage_like"
    if parts.path in ("", "/"):
        return "other_root"
    return "other_inner"


def cohort_counts(frame: pd.DataFrame, predictions: np.ndarray) -> dict:
    positive = frame["label"].to_numpy() == 1
    return {
        "tp": int(np.count_nonzero(predictions & positive)),
        "phishing": int(np.count_nonzero(positive)),
        "fp": int(np.count_nonzero(predictions & ~positive)),
        "normal": int(np.count_nonzero(~positive)),
    }


def select_balanced_threshold(labels: np.ndarray, scores: np.ndarray) -> float:
    """Maximize balanced accuracy, preferring fewer false positives at a tie."""
    fpr, recall, thresholds = roc_curve(labels, scores, drop_intermediate=False)
    positive = int(np.count_nonzero(labels == 1))
    negative = len(labels) - positive
    tp = np.rint(recall * positive).astype(np.int64)
    fp = np.rint(fpr * negative).astype(np.int64)
    # This integer difference has the same ordering as recall minus FPR.
    best = max(range(len(thresholds)), key=lambda i: (tp[i] * negative - fp[i] * positive, -fp[i]))
    threshold = thresholds[best]
    return float(threshold if isfinite(threshold) else np.nextafter(scores.max(), np.inf))


def select_hybrid_thresholds(labels, ai_scores, rule_scores, ordinary, ai_key):
    """Select high cutoffs for automatic alerts from the shared candidate grid."""
    positive = int(np.count_nonzero(labels == 1))
    negative = len(labels) - positive
    candidates = []
    for ai_high, rule_high in product(AI_HIGH_CANDIDATES, RULE_HIGH_CANDIDATES):
        high = {ai_key: ai_high, "manual_rules": rule_high}
        if any(high[key] <= ordinary[key] for key in high):
            continue
        alerts = counts(labels, classify(ai_scores, rule_scores, ordinary, high, ai_key))["alert"]
        tp, fp = alerts["phishing"], alerts["normal"]
        candidates.append((tp * negative - fp * positive, -fp, ai_high, rule_high))
    if not candidates:
        raise ValueError("No high threshold pair exceeds both ordinary thresholds.")
    _, _, ai_high, rule_high = max(candidates)
    return {ai_key: ai_high, "manual_rules": rule_high}


def run(data: Path) -> dict:
    original = data / "member2-v1"
    extension = data / "ext"
    external = data / "external-validation-1000"
    mixed = data / "mixed-pages-6000"
    v1_dir = original / "results"
    rf2_dir = data / "member2-v2" / "provisional"
    lr2_dir = data / "member2-v2" / "logistic-regression"
    v3_dir = data / "member2-v3" / "mixed-run"
    v1, rf2, lr2, v3 = (read_json(folder / "run_metrics.json") for folder in (v1_dir, rf2_dir, lr2_dir, v3_dir))
    extension_entry = read_json(extension / "development_manifest.json")["datasets"]["val_ext"]
    external_entry = read_json(external / "dataset_manifest.json")
    mixed_entry = read_json(mixed / "dataset_manifest.json")["splits"]["val"]

    original_path = checked_file(original / "val.csv", v1["data"]["validation"]["sha256"])
    normal_path = checked_file(extension / "val_ext.csv", extension_entry["sha256"])
    normal_pages_path = checked_file(extension / "val_ext_pages.csv", extension_entry["metadata_sha256"])
    external_path = checked_file(external / "val_external.csv", external_entry["files"]["val_external.csv"])
    mixed_path = checked_file(mixed / "val_mixed.csv", mixed_entry["files"]["val_mixed.csv"])
    initial = load_dataset(original_path).loc[lambda frame: frame["label"].eq(1)].reset_index(drop=True)
    normal_pages = load_dataset(normal_path)
    normal_metadata = pd.read_csv(normal_pages_path, keep_default_na=False)
    if not normal_pages["url"].equals(normal_metadata["url"]):
        raise ValueError("Page annotations do not align with the normal URLs.")
    normal_pages["page_type"] = normal_metadata["page_type"]
    phishing_pages = load_dataset(external_path).loc[lambda frame: frame["label"].eq(1)].copy()
    phishing_pages["page_type"] = phishing_pages["url"].map(phishing_shape)
    pages = pd.concat([normal_pages, phishing_pages], ignore_index=True)
    datasets = {"initial": initial, "page_detail": pages, "mixed": load_dataset(mixed_path)}
    external_frame = load_dataset(external_path)
    expected_sizes = {
        "initial": {1: 600}, "page_detail": {0: 345, 1: 500}, "mixed": {0: 600, 1: 600},
    }
    combined_urls = pd.concat([frame["url"] for frame in datasets.values()])
    if not combined_urls.is_unique or any(
        frame["label"].value_counts().to_dict() != expected_sizes[key] for key, frame in datasets.items()
    ):
        raise ValueError("The three dashboard cohorts must match their label counts and have disjoint URLs.")
    if (
        not external_frame["url"].is_unique
        or external_frame["label"].value_counts().to_dict() != {0: 500, 1: 500}
        or v3["inputs"]["external_files"]["val_external.csv"] != sha256(external_path)
        or v3["inputs"]["validation"]["files"]["val_mixed.csv"] != sha256(mixed_path)
    ):
        raise ValueError("The mixed and external validation data must match the saved v3 snapshots.")
    for code_path, digest in rf2["code_and_config_sha256"].items():
        checked_file(PROJECT_ROOT / code_path, digest)
    for code_path, digest in v3["code_sha256"].items():
        checked_file(PROJECT_ROOT / code_path, digest)

    model_entries = (
        ("ai_v1_rf", v1_dir, v1["models"]["random_forest"], v1["models"]["random_forest"]["threshold"]),
        ("ai_v1_lr", v1_dir, v1["models"]["logistic_regression"], v1["models"]["logistic_regression"]["threshold"]),
        ("ai_v2_rf", rf2_dir, rf2["ai_v2_rf"], rf2["methods"]["ai_v2_rf"]["threshold"]),
        ("ai_v2_lr", lr2_dir, lr2, lr2["methods"]["ai_v2_lr"]["threshold"]),
        ("ai_v3_rf", v3_dir, v3["methods"]["ai_v3_rf"], v3["methods"]["ai_v3_rf"]["threshold"]),
        ("ai_v3_lr", v3_dir, v3["methods"]["ai_v3_lr"], v3["methods"]["ai_v3_lr"]["threshold"]),
    )
    methods = {}
    v3_keys = ("rule_v3", "ai_v3_rf", "ai_v3_lr")
    v3_scores = {key: {} for key in v3_keys}
    mixed_labels = datasets["mixed"]["label"].to_numpy()

    def summarize(cohorts, scores, threshold):
        row = {"threshold": threshold}
        for dataset, frame in cohorts.items():
            predictions = scores[dataset] >= threshold
            row[dataset] = cohort_counts(frame, predictions)
            if dataset == "page_detail":
                row["page_groups"] = {
                    kind: cohort_counts(group, predictions[group.index])
                    for kind, group in frame.groupby("page_type")
                }
        return row

    def score(key, score_urls, threshold, artifact_sha256):
        scores = {dataset: score_urls(frame["url"].tolist()) for dataset, frame in datasets.items()}
        cohorts = datasets
        if key in v3_scores:
            threshold = select_balanced_threshold(mixed_labels, scores["mixed"])
            scores["external"] = score_urls(external_frame["url"].tolist())
            v3_scores[key] = scores
            cohorts = {**datasets, "external": external_frame}
        methods[key] = {"artifact_sha256": artifact_sha256, **summarize(cohorts, scores, threshold)}

    for key, folder, entry, threshold in model_entries:
        model = joblib.load(checked_file(folder / entry["model"], entry["model_sha256"]))
        if model["threshold"] != threshold:
            raise ValueError(f"{key} threshold does not match its saved record.")
        score(key, lambda urls: phishing_scores(model["pipeline"], urls), threshold, entry["model_sha256"])

    rule_v2 = RuleV2Detector()
    for key, detector in (("rule_v1", URLRuleDetector()), ("rule_v2", rule_v2)):
        if detector.threshold != rf2["methods"][key]["threshold"]:
            raise ValueError(f"{key} threshold does not match its saved record.")
        score(key, lambda urls: np.array([detector.detect(url)["score"] for url in urls]),
              detector.threshold, sha256(detector.config_path))

    rule_v3_path = data / "member2-v3" / "rule-calibrated" / "run_metrics.json"
    rule_v3 = read_json(rule_v3_path)
    if (
        rule_v3["method"] != "rule_v3"
        or rule_v3["rule_config_sha256"] != sha256(rule_v2.config_path)
        or rule_v3["v3_training_record_sha256"] != sha256(v3_dir / "run_metrics.json")
        or rule_v3["validation_files"] != mixed_entry["files"]
        or not isfinite(rule_v3["threshold"])
    ):
        raise ValueError("Rule-v3 calibration does not match the saved rules and v3 run.")
    score("rule_v3", lambda urls: np.array([rule_v2.detect(url)["score"] for url in urls]),
          rule_v3["threshold"], sha256(rule_v3_path))

    hybrids = {}
    for key, ai_key in (("ai_v3_rf", "random_forest"), ("ai_v3_lr", "logistic_regression")):
        ordinary = {ai_key: methods[key]["threshold"], "manual_rules": methods["rule_v3"]["threshold"]}
        ai_scores, rule_scores = v3_scores[key], v3_scores["rule_v3"]
        high = select_hybrid_thresholds(mixed_labels, ai_scores["mixed"], rule_scores["mixed"], ordinary, ai_key)
        cohorts = {}
        for dataset, frame in {**datasets, "external": external_frame}.items():
            decisions = classify(ai_scores[dataset], rule_scores[dataset], ordinary, high, ai_key)
            cohorts[dataset] = counts(frame["label"].to_numpy(), decisions)
        hybrids[ai_key] = {
            "ordinary_thresholds": ordinary,
            "high_thresholds": high,
            "cohorts": cohorts,
        }

    return {
        "scope": "dashboard comparison including the current v3 and two three-way v3 hybrids",
        "inputs": {
            "initial": {"csv_sha256": sha256(original_path), "filter": "label=1"},
            "page_detail": {
                "normal_csv_sha256": sha256(normal_path),
                "normal_metadata_sha256": sha256(normal_pages_path),
                "phishing_csv_sha256": sha256(external_path), "phishing_filter": "label=1",
            },
            "mixed": {"csv_sha256": sha256(mixed_path)},
            "external": {"csv_sha256": sha256(external_path)},
        },
        "v3_calibration": {
            "cohort": "mixed",
            "selection": "maximize balanced accuracy, then minimize false positives",
            "hybrid_selection": "same objective for automatic alerts, then prefer higher cutoffs",
            "high_threshold_candidates": {"ai": AI_HIGH_CANDIDATES, "manual_rules": RULE_HIGH_CANDIDATES},
        },
        "methods": methods,
        "hybrids": hybrids,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=PROJECT_ROOT / "data")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.data_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
