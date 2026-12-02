"""Train the two v3 models on the mixed-page dataset and score fixed baselines."""

from __future__ import annotations

import argparse
import json
import os
import platform
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone

from src.data_loader import load_dataset
from src.evaluate import compute_metrics
from src.rule_v2 import RuleV2Detector
from src.rules import PROJECT_ROOT
from src_ml.model import phishing_scores
from src_ml.train import choose_threshold, sha256
from src_ml.train_v2 import checked_file


def read_split(directory: Path, name: str, files: dict, rows: int):
    data_name, metadata_name = f"{name}.csv", f"{name}_metadata.csv"
    frame = load_dataset(checked_file(directory / data_name, files[data_name]))
    metadata = pd.read_csv(checked_file(directory / metadata_name, files[metadata_name]), keep_default_na=False)
    if (
        len(frame) != rows
        or frame["label"].value_counts().to_dict() != {0: rows // 2, 1: rows // 2}
        or not frame["url"].is_unique
        or not frame[["url", "label"]].equals(metadata[["url", "label"]])
        or metadata["site_group"].eq("").any()
        or set(metadata["path_type"]) != {"root", "non_root"}
    ):
        raise ValueError(f"{name} does not match its balanced snapshot and metadata.")
    return frame, metadata


def results(frame: pd.DataFrame, metadata: pd.DataFrame, scores: np.ndarray, threshold: float) -> dict:
    predictions = (scores >= threshold).astype(int)
    metrics = compute_metrics(frame["label"], predictions.tolist())
    columns = ["label", "page_type" if "page_type" in metadata else "path_type"]
    metrics["groups"] = {}
    for (label, kind), rows in metadata.groupby(columns):
        guessed_phish = int(predictions[rows.index].sum())
        correct = guessed_phish if label == 1 else len(rows) - guessed_phish
        metrics["groups"][f"{label}_{kind}"] = {"n": len(rows), "correct": correct}
    return metrics


def run_training(mixed_dir: Path, external_dir: Path, baseline_dir: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}")
    mixed_path = mixed_dir / "dataset_manifest.json"
    external_path = external_dir / "dataset_manifest.json"
    mixed = json.loads(mixed_path.read_text(encoding="utf-8"))
    external = json.loads(external_path.read_text(encoding="utf-8"))
    train_meta = mixed["splits"]["train"]
    val_meta = mixed["splits"]["val"]
    train, train_pages = read_split(mixed_dir, "train_mixed", train_meta["files"], train_meta["rows"])
    val, val_pages = read_split(mixed_dir, "val_mixed", val_meta["files"], val_meta["rows"])
    external_frame, external_pages = read_split(external_dir, "val_external", external["files"], external["rows"])
    for first, second in combinations((train_pages, val_pages, external_pages), 2):
        if set(first["site_group"]) & set(second["site_group"]) or set(first["url"]) & set(second["url"]):
            raise ValueError("The fitting, validation, and external website groups must be disjoint.")
    for pages, entry in ((train_pages, train_meta), (val_pages, val_meta)):
        if pages["page_type"].value_counts().to_dict() != entry["by_page_type"]:
            raise ValueError("The mixed page-type metadata does not match its manifest.")

    rf_dir = baseline_dir / "provisional"
    lr_dir = baseline_dir / "logistic-regression"
    rf_record = rf_dir / "run_metrics.json"
    lr_record = lr_dir / "run_metrics.json"
    rf_v2 = json.loads(rf_record.read_text(encoding="utf-8"))
    lr_v2 = json.loads(lr_record.read_text(encoding="utf-8"))
    for path, digest in rf_v2["code_and_config_sha256"].items():
        checked_file(PROJECT_ROOT / path, digest)
    budget = rf_v2["ai_v2_rf"]["selection"]["max_original_fp"]
    if budget != lr_v2["selection"]["max_original_fp"] or not 0 <= budget <= int(val["label"].eq(0).sum()):
        raise ValueError("The prior false-positive budget must agree and fit the mixed validation split.")

    baselines = (
        ("rf", rf_dir, rf_v2["ai_v2_rf"], rf_v2["methods"]["ai_v2_rf"]["threshold"],
         rf_v2["ai_v2_rf"]["parameters"]),
        ("lr", lr_dir, lr_v2, lr_v2["methods"]["ai_v2_lr"]["threshold"],
         {**lr_v2["parameters"], **lr_v2["fixed_parameters"]}),
    )
    val_urls = val["url"].tolist()
    train_urls = train["url"].tolist()
    external_urls = external_frame["url"].tolist()
    labels = val["label"].to_numpy()
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".v3-", dir=output.parent) as temporary:
        result_dir = Path(temporary) / "run"
        result_dir.mkdir()
        record = {
            "scope": "mixed-page development validation and frozen external evaluation",
            "sealed_original_holdout_overlap": mixed["sealed_original_holdout_overlap"],
            "inputs": {
                "mixed_manifest_sha256": sha256(mixed_path),
                "external_manifest_sha256": sha256(external_path),
                "rf_v2_record_sha256": sha256(rf_record),
                "lr_v2_record_sha256": sha256(lr_record),
                "training": train_meta,
                "validation": val_meta,
                "external_files": external["files"],
            },
            "max_mixed_validation_false_positives": budget,
            "threshold_selection": "maximize phishing detections on val_mixed at the FP budget, then minimize FP",
            "environment": {
                "python": platform.python_version(), "python_hash_seed": os.environ.get("PYTHONHASHSEED"),
                "scikit_learn": sklearn.__version__, "numpy": np.__version__,
                "pandas": pd.__version__, "joblib": joblib.__version__,
            },
            "code_sha256": {name: sha256(PROJECT_ROOT / name) for name in (
                "src/data_loader.py", "src/evaluate.py", "src_ml/model.py",
                "src_ml/train.py", "src_ml/train_v2.py", "src_ml/train_v3.py",
            )},
            "methods": {},
        }

        def write_method(name, val_scores, external_scores, threshold, **fields):
            method = {
                **fields,
                "threshold": threshold,
                "mixed_validation": results(val, val_pages, val_scores, threshold),
                "external_validation": results(external_frame, external_pages, external_scores, threshold),
            }
            for split, frame, scores in (("val_mixed", val, val_scores),
                                          ("val_external", external_frame, external_scores)):
                file = result_dir / f"{split}_predictions_{name}.csv"
                pd.DataFrame({
                    "url": frame["url"], "pred_label": (scores >= threshold).astype(int), "score": scores,
                }).to_csv(file, index=False)
                method[f"{split}_predictions"] = {"file": file.name, "sha256": sha256(file)}
            record["methods"][name] = method

        rule = RuleV2Detector()
        if rule.threshold != rf_v2["methods"]["rule_v2"]["threshold"]:
            raise ValueError("Rule-v2 threshold differs from the recorded baseline.")
        write_method(
            "rule_v2",
            np.array([rule.detect(url)["score"] for url in val_urls]),
            np.array([rule.detect(url)["score"] for url in external_urls]),
            rule.threshold, config_sha256=sha256(rule.config_path),
        )

        for name, folder, entry, fixed_threshold, parameters in baselines:
            saved = joblib.load(checked_file(folder / entry["model"], entry["model_sha256"]))
            if saved["threshold"] != fixed_threshold:
                raise ValueError(f"The stored {name} v2 threshold differs from its run record.")
            v2_scores = phishing_scores(saved["pipeline"], val_urls)
            matched = choose_threshold(labels, v2_scores, budget)
            write_method(
                f"ai_v2_{name}", v2_scores, phishing_scores(saved["pipeline"], external_urls), fixed_threshold,
                model_sha256=entry["model_sha256"],
                mixed_diagnostic_at_same_budget={"threshold": matched, **results(val, val_pages, v2_scores, matched)},
            )
            pipeline = clone(saved["pipeline"]).fit(train_urls, train["label"])
            val_scores = phishing_scores(pipeline, val_urls)
            threshold = choose_threshold(labels, val_scores, budget)
            filename = {"rf": "random_forest_v3.joblib", "lr": "logistic_regression_v3.joblib"}[name]
            model = result_dir / filename
            joblib.dump({"pipeline": pipeline, "threshold": threshold, "method": f"{name}_v3"}, model, compress=3)
            write_method(
                f"ai_v3_{name}", val_scores, phishing_scores(pipeline, external_urls), threshold,
                model=filename, model_sha256=sha256(model), parameters=parameters,
            )

        (result_dir / "run_metrics.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        result_dir.rename(output)
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("mixed-dir", "external-dir", "baseline-dir", "output-dir"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    try:
        record = run_training(args.mixed_dir, args.external_dir, args.baseline_dir, args.output_dir)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    for name, model in record["methods"].items():
        mixed, external = model["mixed_validation"], model["external_validation"]
        print(f"{name}: mixed TP={mixed['tp']} FP={mixed['fp']}; external TP={external['tp']} FP={external['fp']}")


if __name__ == "__main__":
    main()
