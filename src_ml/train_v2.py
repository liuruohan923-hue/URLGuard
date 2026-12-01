"""Train AI-v2 and compare the rule and AI versions on development data."""

from __future__ import annotations

import argparse
import json
import os
import platform
from pathlib import Path
from tempfile import TemporaryDirectory

import joblib
import numpy as np
import pandas as pd
import sklearn
import yaml
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline

from src.data_loader import load_dataset
from src.detector import URLRuleDetector
from src.evaluate import predict_frame
from src.rule_v2 import RuleV2Detector, V2_CONFIG_PATH
from src.rules import DEFAULT_CONFIG_PATH, PROJECT_ROOT
from src_ml.model import RuleFeatures, phishing_scores
from src_ml.train import choose_threshold, homepage_shaped, sha256, validation_result


def checked_file(path: Path, expected_sha256: str) -> Path:
    if sha256(path) != expected_sha256:
        raise ValueError(f"SHA256 does not match the recorded snapshot: {path}")
    return path


def read_ext_split(directory: Path, name: str, entry: dict) -> tuple[pd.DataFrame, pd.DataFrame]:
    csv_path = checked_file(directory / f"{name}.csv", entry["sha256"])
    pages_path = checked_file(directory / f"{name}_pages.csv", entry["metadata_sha256"])
    frame = load_dataset(csv_path)
    pages = pd.read_csv(pages_path, keep_default_na=False)
    if len(frame) != entry["rows"] or set(frame["label"]) != {0}:
        raise ValueError(f"{name} must match the snapshot row count and contain only normal URLs.")
    if not frame["url"].equals(pages["url"]):
        raise ValueError(f"{name} URLs and page metadata must have identical order.")
    if (
        pages["page_type"].value_counts().to_dict() != entry["by_page_type"]
        or pages["site_group"].eq("").any()
        or pages["site_group"].nunique() != entry["site_groups"]
        or not set(pages["non_www_subdomain"]).issubset({0, 1})
        or int(pages["non_www_subdomain"].sum()) != entry["non_www_subdomain"]
    ):
        raise ValueError(f"{name} page metadata does not match the snapshot.")
    return frame, pages


def select_ai_threshold(
    labels: np.ndarray,
    scores: np.ndarray,
    ext_scores: np.ndarray,
    login: np.ndarray,
    max_fp: int,
    min_tp: int,
) -> tuple[float, bool]:
    """Keep the original FP budget and v1 recall before optimizing login FP."""
    positive, normal = scores[labels == 1], scores[labels == 0]
    login_scores = ext_scores[login]
    eligible = []
    for threshold in np.unique(np.concatenate([scores, ext_scores])):
        false_positives = int(np.count_nonzero(normal >= threshold))
        true_positives = int(np.count_nonzero(positive >= threshold))
        if false_positives <= max_fp and true_positives >= min_tp:
            eligible.append((
                int(np.count_nonzero(login_scores >= threshold)),
                -true_positives,
                int(np.count_nonzero(ext_scores >= threshold)),
                false_positives,
                -float(threshold),
            ))
    if eligible:
        return -min(eligible)[-1], True
    return choose_threshold(labels, scores, max_fp), False


def score_model(model: dict, frame: pd.DataFrame) -> pd.DataFrame:
    scores = phishing_scores(model["pipeline"], frame["url"].tolist())
    return pd.DataFrame({
        "url": frame["url"],
        "pred_label": (scores >= model["threshold"]).astype(int),
        "score": scores,
    })


def ext_metrics(predictions: pd.Series, pages: pd.DataFrame) -> dict:
    cohorts = {"all": predictions}
    cohorts.update({
        name: predictions.loc[rows.index] for name, rows in pages.groupby("page_type")
    })
    cohorts["non_www_subdomain"] = predictions.loc[pages["non_www_subdomain"].eq(1)]
    return {
        name: {"n": len(values), "fp": int(values.sum()), "fpr": float(values.mean())}
        for name, values in cohorts.items() if len(values)
    }


def run_training(original_dir: Path, ext_dir: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}")
    saved = original_dir / "results"
    v1_record_path = saved / "run_metrics.json"
    v1 = json.loads(v1_record_path.read_text(encoding="utf-8"))
    ext_manifest_path = ext_dir / "development_manifest.json"
    ext = json.loads(ext_manifest_path.read_text(encoding="utf-8"))
    for path, digest in v1["feature_code_and_config_sha256"].items():
        checked_file(PROJECT_ROOT / path, digest)

    train = load_dataset(checked_file(original_dir / "train.csv", v1["data"]["train"]["sha256"]))
    val = load_dataset(checked_file(original_dir / "val.csv", v1["data"]["validation"]["sha256"]))
    for name, frame, entry in (
        ("train", train, v1["data"]["train"]),
        ("val", val, v1["data"]["validation"]),
    ):
        if set(frame["label"]) != {0, 1} or len(frame) != entry["rows"]:
            raise ValueError(f"{name} must match the original snapshot and contain both labels.")
    extra_train, train_pages = read_ext_split(ext_dir, "train_ext", ext["datasets"]["train_ext"])
    extra_val, val_pages = read_ext_split(ext_dir, "val_ext", ext["datasets"]["val_ext"])
    if not pd.concat([train, val, extra_train, extra_val])["url"].is_unique:
        raise ValueError("The four development inputs contain duplicate or overlapping URLs.")
    if set(train_pages["site_group"]) & set(val_pages["site_group"]):
        raise ValueError("The extension train and validation site groups overlap.")

    val_labels = val["label"].to_numpy()
    homepage_phishing = (val_labels == 1) & np.array([homepage_shaped(url) for url in val["url"]])
    max_fp = v1["max_validation_false_positives"]
    v1_rf = v1["models"]["random_forest"]
    parameters = {**v1_rf["fixed_parameters"], **v1_rf["parameters"], "n_jobs": 1}

    combined = pd.concat([train, extra_train], ignore_index=True)
    fitted = Pipeline([
        ("features", RuleFeatures()),
        ("classifier", RandomForestClassifier(**parameters)),
    ]).fit(combined["url"].tolist(), combined["label"])
    val_scores = phishing_scores(fitted, val["url"].tolist())
    ext_scores = phishing_scores(fitted, extra_val["url"].tolist())
    threshold, v1_recall_met = select_ai_threshold(
        val_labels, val_scores, ext_scores, val_pages["page_type"].eq("login").to_numpy(),
        max_fp, v1_rf["validation"]["tp"],
    )
    ai_v2 = {"pipeline": fitted, "threshold": threshold, "method": "random_forest_v2"}
    model_v1, model_lr = (
        joblib.load(checked_file(saved / entry["model"], entry["model_sha256"]))
        for entry in (v1_rf, v1["models"]["logistic_regression"])
    )
    rule_v1, rule_v2 = URLRuleDetector(), RuleV2Detector()
    baselines = {
        "rule_v1": v1["rule_v1"],
        "ai_v1_rf": v1_rf,
        "ai_v1_lr": v1["models"]["logistic_regression"],
    }
    methods = [
        ("rule_v1", rule_v1.threshold, predict_frame(val, rule_v1), predict_frame(extra_val, rule_v1)),
        ("rule_v2", rule_v2.threshold, predict_frame(val, rule_v2), predict_frame(extra_val, rule_v2)),
        ("ai_v1_rf", model_v1["threshold"], score_model(model_v1, val), score_model(model_v1, extra_val)),
        ("ai_v1_lr", model_lr["threshold"], score_model(model_lr, val), score_model(model_lr, extra_val)),
        ("ai_v2_rf", threshold, score_model(ai_v2, val), score_model(ai_v2, extra_val)),
    ]

    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".v2-", dir=output.parent) as temp:
        result_dir = Path(temp) / "run"
        result_dir.mkdir()
        data_file = "random_forest_v2.joblib"
        joblib.dump(ai_v2, result_dir / data_file, compress=3)
        manifest = {
            "scope": "development validation",
            "extension_manifest_status": ext["status"],
            "inputs": {
                "v1_run_sha256": sha256(v1_record_path),
                "extension_manifest_sha256": sha256(ext_manifest_path),
                "original": v1["data"],
                "extension_development": {
                    name: ext["datasets"][name] for name in ("train_ext", "val_ext")
                },
            },
            "environment": {
                "python": platform.python_version(),
                "python_hash_seed": os.environ.get("PYTHONHASHSEED"),
                "scikit_learn": sklearn.__version__,
                "numpy": np.__version__,
                "pandas": pd.__version__,
                "pyyaml": yaml.__version__,
                "joblib": joblib.__version__,
            },
            "code_and_config_sha256": {
                **v1["feature_code_and_config_sha256"],
                **{
                    str(path.relative_to(PROJECT_ROOT)): sha256(path)
                    for path in (
                        Path(__file__).resolve(), PROJECT_ROOT / "src" / "rule_v2.py",
                        PROJECT_ROOT / "src" / "rules.py", PROJECT_ROOT / "src" / "evaluate.py",
                        V2_CONFIG_PATH,
                    )
                },
            },
            "rule_configs": {
                "rule_v1": str(DEFAULT_CONFIG_PATH.relative_to(PROJECT_ROOT)),
                "rule_v2": str(V2_CONFIG_PATH.relative_to(PROJECT_ROOT)),
            },
            "ai_v2_rf": {
                "model": data_file,
                "model_sha256": sha256(result_dir / data_file),
                "parameters": parameters,
                "training_rows": len(combined),
                "training_normal": int(combined["label"].eq(0).sum()),
                "training_phishing": int(combined["label"].eq(1).sum()),
                "selection": {
                    "max_original_fp": max_fp,
                    "target_original_tp": v1_rf["validation"]["tp"],
                    "met_v1_recall_under_fp_budget": v1_recall_met,
                    "policy": "minimize login FP subject to both constraints; otherwise maximize original TP under FP budget",
                },
            },
            "methods": {},
        }
        for name, cutoff, original, extended in methods:
            metrics = validation_result(val_labels, original["pred_label"].to_numpy(), homepage_phishing)
            result = {
                "threshold": cutoff,
                "original_validation": metrics,
                "extension_validation": ext_metrics(extended["pred_label"], val_pages),
            }
            original_baseline = baselines.get(name)
            if original_baseline and (
                cutoff != original_baseline["threshold"] or metrics != original_baseline["validation"]
            ):
                raise ValueError(f"Original validation did not reproduce the stored baseline: {name}")
            for split, scored in (("val", original), ("val_ext", extended)):
                columns = ["url", "pred_label", "score"]
                if "triggered" in scored:
                    columns.append("triggered")
                path = result_dir / f"{split}_predictions_{name}.csv"
                scored[columns].to_csv(path, index=False)
                result[f"{split}_predictions"] = {"file": path.name, "sha256": sha256(path)}
            manifest["methods"][name] = result
        (result_dir / "run_metrics.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        result_dir.rename(output)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original-dir", type=Path, required=True)
    parser.add_argument("--ext-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = run_training(args.original_dir, args.ext_dir, args.output_dir)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    for name, metrics in result["methods"].items():
        original = metrics["original_validation"]
        ext = metrics["extension_validation"]["all"]
        print(f"{name}: original TP={original['tp']} FP={original['fp']}, extension FP={ext['fp']}/{ext['n']}")
    print(f"Extension data status: {result['extension_manifest_status']}")


if __name__ == "__main__":
    main()
