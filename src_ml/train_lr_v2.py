"""Fit the v1 character TF-IDF and logistic regression pipeline on expanded training data."""

from __future__ import annotations

import argparse
import json
import platform
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone

from src.data_loader import load_dataset
from src.rules import PROJECT_ROOT
from src_ml.model import phishing_scores
from src_ml.train import homepage_shaped, sha256, validation_result
from src_ml.train_v2 import checked_file, ext_metrics, read_ext_split, score_model, select_ai_threshold


def run_training(original_dir: Path, ext_dir: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}")

    baseline_dir = original_dir / "results"
    baseline_record = baseline_dir / "run_metrics.json"
    v1 = json.loads(baseline_record.read_text(encoding="utf-8"))
    ext_record = ext_dir / "development_manifest.json"
    ext = json.loads(ext_record.read_text(encoding="utf-8"))
    train_info, val_info = v1["data"]["train"], v1["data"]["validation"]
    train = load_dataset(checked_file(original_dir / "train.csv", train_info["sha256"]))
    val = load_dataset(checked_file(original_dir / "val.csv", val_info["sha256"]))
    for frame, entry in ((train, train_info), (val, val_info)):
        if len(frame) != entry["rows"] or set(frame["label"]) != {0, 1}:
            raise ValueError("Original splits must match their recorded row counts and contain both labels.")
    train_ext, train_pages = read_ext_split(ext_dir, "train_ext", ext["datasets"]["train_ext"])
    val_ext, val_pages = read_ext_split(ext_dir, "val_ext", ext["datasets"]["val_ext"])
    if not pd.concat([train, val, train_ext, val_ext])["url"].is_unique:
        raise ValueError("The development splits contain duplicate or overlapping URLs.")
    if set(train_pages["site_group"]) & set(val_pages["site_group"]):
        raise ValueError("The extension train and validation site groups overlap.")

    entry = v1["models"]["logistic_regression"]
    baseline = joblib.load(checked_file(baseline_dir / entry["model"], entry["model_sha256"]))
    if baseline["threshold"] != entry["threshold"]:
        raise ValueError("The saved LR-v1 threshold does not match its record.")

    combined = pd.concat([train, train_ext], ignore_index=True)
    pipeline = clone(baseline["pipeline"]).fit(combined["url"].tolist(), combined["label"])
    labels = val["label"].to_numpy()
    budget = v1["max_validation_false_positives"]
    target_tp = entry["validation"]["tp"]
    threshold, recall_met = select_ai_threshold(
        labels,
        phishing_scores(pipeline, val["url"].tolist()),
        phishing_scores(pipeline, val_ext["url"].tolist()),
        val_pages["page_type"].eq("login").to_numpy(),
        budget,
        target_tp,
    )
    lr_v2 = {"pipeline": pipeline, "threshold": threshold, "method": "logistic_regression_v2"}
    positive = labels == 1
    homepage = positive & np.array([homepage_shaped(url) for url in val["url"]])
    with_path = positive & np.array([urlsplit(url).path not in ("", "/") for url in val["url"]])
    shapes = {
        "homepage_shaped": homepage,
        "non_root_path": with_path,
        "other_root": positive & ~homepage & ~with_path,
    }

    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".lr-v2-", dir=output.parent) as temp:
        result_dir = Path(temp) / "run"
        result_dir.mkdir()
        model_file = result_dir / "logistic_regression_v2.joblib"
        joblib.dump(lr_v2, model_file, compress=3)
        record = {
            "scope": "development validation",
            "extension_manifest_status": ext["status"],
            "inputs": {
                "original": v1["data"],
                "extension": {name: ext["datasets"][name] for name in ("train_ext", "val_ext")},
                "baseline_run_sha256": sha256(baseline_record),
                "baseline_model_sha256": entry["model_sha256"],
                "extension_manifest_sha256": sha256(ext_record),
            },
            "environment": {
                "python": platform.python_version(),
                "scikit_learn": sklearn.__version__,
                "numpy": np.__version__,
                "pandas": pd.__version__,
                "joblib": joblib.__version__,
            },
            "code_sha256": {
                name: sha256(PROJECT_ROOT / name) for name in (
                    "src/data_loader.py", "src/evaluate.py", "src_ml/model.py",
                    "src_ml/train.py", "src_ml/train_v2.py", "src_ml/train_lr_v2.py",
                )
            },
            "model": model_file.name,
            "model_sha256": sha256(model_file),
            "parameters": entry["parameters"],
            "fixed_parameters": entry["fixed_parameters"],
            "training": {
                "rows": len(combined),
                "normal": int(combined["label"].eq(0).sum()),
                "phishing": int(combined["label"].eq(1).sum()),
            },
            "selection": {
                "max_original_fp": budget,
                "target_original_tp": target_tp,
                "met_v1_recall_under_fp_budget": recall_met,
                "policy": "minimize login FP subject to both constraints; otherwise maximize original TP under FP budget",
            },
            "methods": {},
        }
        for name, model in (("ai_v1_lr", baseline), ("ai_v2_lr", lr_v2)):
            original = score_model(model, val)
            expanded = score_model(model, val_ext)
            predictions = original["pred_label"].to_numpy()
            validation = validation_result(labels, predictions, homepage)
            if name == "ai_v1_lr" and validation != entry["validation"]:
                raise ValueError("Original validation did not reproduce the saved LR-v1 baseline.")
            metrics = {
                "threshold": model["threshold"],
                "original_validation": validation,
                "extension_validation": ext_metrics(expanded["pred_label"], val_pages),
                "phishing_by_url_shape": {
                    shape: {"n": int(mask.sum()), "tp": int(predictions[mask].sum())}
                    for shape, mask in shapes.items()
                },
            }
            for split, scored in (("val", original), ("val_ext", expanded)):
                path = result_dir / f"{split}_predictions_{name}.csv"
                scored.to_csv(path, index=False)
                metrics[f"{split}_predictions"] = {"file": path.name, "sha256": sha256(path)}
            record["methods"][name] = metrics
        (result_dir / "run_metrics.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        result_dir.rename(output)
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original-dir", type=Path, required=True)
    parser.add_argument("--ext-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        record = run_training(args.original_dir, args.ext_dir, args.output_dir)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    for name, metrics in record["methods"].items():
        original, expanded = metrics["original_validation"], metrics["extension_validation"]["all"]
        print(f"{name}: original TP={original['tp']} FP={original['fp']}, extension FP={expanded['fp']}/{expanded['n']}")


if __name__ == "__main__":
    main()
