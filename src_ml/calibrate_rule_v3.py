"""Calibrate manual-rule scores on mixed validation and evaluate externally."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from src.evaluate import predict_frame
from src.rule_v2 import RuleV2Detector
from src.rules import PROJECT_ROOT
from src_ml.train import choose_threshold, sha256
from src_ml.train_v2 import checked_file
from src_ml.train_v3 import read_split, results


def calibrate(data: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}")
    run_path = data / "member2-v3" / "mixed-run" / "run_metrics.json"
    run = json.loads(run_path.read_text(encoding="utf-8"))
    inputs = run["inputs"]
    v2_path = checked_file(
        data / "member2-v2" / "provisional" / "run_metrics.json", inputs["rf_v2_record_sha256"]
    )
    v2 = json.loads(v2_path.read_text(encoding="utf-8"))
    for path, digest in {**v2["code_and_config_sha256"], **run["code_sha256"]}.items():
        checked_file(PROJECT_ROOT / path, digest)

    mixed = inputs["validation"]
    val, val_pages = read_split(data / "mixed-pages-6000", "val_mixed", mixed["files"], mixed["rows"])
    detector = RuleV2Detector()
    frozen_rule = run["methods"]["rule_v2"]
    if sha256(detector.config_path) != frozen_rule["config_sha256"] or detector.threshold != frozen_rule["threshold"]:
        raise ValueError("The Rule-v2 configuration differs from the saved v3 baseline.")

    budget = run["max_mixed_validation_false_positives"]
    val_scores = predict_frame(val, detector)
    threshold = choose_threshold(val["label"].to_numpy(), val_scores["score"].to_numpy(), budget)

    external, external_pages = read_split(
        data / "external-validation-1000", "val_external", inputs["external_files"], 1000
    )
    if set(val_pages["site_group"]) & set(external_pages["site_group"]) or set(val["url"]) & set(external["url"]):
        raise ValueError("Calibration and external evaluation must have disjoint websites and URLs.")
    external_scores = predict_frame(external, detector)

    record = {
        "method": "rule_v3",
        "rule_config": str(detector.config_path.relative_to(PROJECT_ROOT)),
        "rule_config_sha256": frozen_rule["config_sha256"],
        "previous_threshold": detector.threshold,
        "threshold": threshold,
        "max_mixed_validation_false_positives": budget,
        "threshold_selection": run["threshold_selection"],
        "v3_training_record_sha256": sha256(run_path),
        "validation_files": mixed["files"],
        "external_files": inputs["external_files"],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".rule-v3-", dir=output.parent) as temporary:
        result_dir = Path(temporary) / "run"
        result_dir.mkdir()
        for name, split, scored, pages in (
            ("mixed_validation", "val_mixed", val_scores, val_pages),
            ("external_validation", "val_external", external_scores, external_pages),
        ):
            scores = scored["score"].to_numpy()
            record[name] = results(scored, pages, scores, threshold)
            scored["pred_label"] = (scores >= threshold).astype(int)
            file = result_dir / f"{split}_predictions_rule_v3.csv"
            scored[["url", "pred_label", "score", "triggered"]].to_csv(file, index=False)
            record[f"{split}_predictions"] = {"file": file.name, "sha256": sha256(file)}
        (result_dir / "run_metrics.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        result_dir.rename(output)
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=PROJECT_ROOT / "data")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        record = calibrate(args.data_dir, args.output)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    print(f"Rule-v3 threshold: {record['threshold']:g}")
    for name in ("mixed_validation", "external_validation"):
        metrics = record[name]
        print(f"{name}: TP={metrics['tp']} FP={metrics['fp']}")


if __name__ == "__main__":
    main()
