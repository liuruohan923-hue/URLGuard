"""Run three-way triage with random forest v3 and Rule-v3 scores."""

from __future__ import annotations

import argparse
import json
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import pandas as pd

from src.rules import PROJECT_ROOT
from src_ml.train import sha256
from src_ml.train_v2 import checked_file
from src_ml.train_v3 import read_split


# Use rounded candidates with a meaningful gap above each ordinary threshold.
AI_HIGH_CANDIDATES = (0.80, 0.85, 0.90, 0.95)
RULE_HIGH_CANDIDATES = (40, 45, 50, 55, 60)


def classify(ai, rules, ordinary, high, ai_key="random_forest"):
    ai_hit = ai >= ordinary[ai_key]
    rule_hit = rules >= ordinary["manual_rules"]
    alert = (ai_hit & rule_hit) | (ai >= high[ai_key]) | (rules >= high["manual_rules"])
    return np.select([alert, ai_hit | rule_hit], ["alert", "review"], default="low_risk")


def counts(labels, decisions):
    return {
        decision: {
            "phishing": int(np.count_nonzero((decisions == decision) & (labels == 1))),
            "normal": int(np.count_nonzero((decisions == decision) & (labels == 0))),
        }
        for decision in ("alert", "review", "low_risk")
    }


def load_scores(split, frame, runs, ordinary):
    scores = {}
    for key, (folder, run) in runs.items():
        entry = run[f"{split}_predictions"]
        predictions = pd.read_csv(checked_file(folder / entry["file"], entry["sha256"]))
        values = predictions["score"].to_numpy()
        if (
            not frame["url"].equals(predictions["url"])
            or not np.isfinite(values).all()
            or not np.array_equal(values >= ordinary[key], predictions["pred_label"].to_numpy())
        ):
            raise ValueError(f"Saved {key} scores do not match the labels and threshold for {split}.")
        scores[key] = values
    return scores["random_forest"], scores["manual_rules"]


def run(data: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}")
    rf_dir = data / "member2-v3" / "mixed-run"
    rule_dir = data / "member2-v3" / "rule-calibrated"
    rf_path = rf_dir / "run_metrics.json"
    rule_path = rule_dir / "run_metrics.json"
    ai_run = json.loads(rf_path.read_text(encoding="utf-8"))
    rule_run = json.loads(rule_path.read_text(encoding="utf-8"))
    inputs = ai_run["inputs"]
    mixed = inputs["validation"]
    if (
        rule_run["v3_training_record_sha256"] != sha256(rf_path)
        or rule_run["validation_files"] != mixed["files"]
        or rule_run["external_files"] != inputs["external_files"]
    ):
        raise ValueError("The saved methods must use the same data snapshots.")

    rf_run = ai_run["methods"]["ai_v3_rf"]
    runs = {"random_forest": (rf_dir, rf_run), "manual_rules": (rule_dir, rule_run)}
    ordinary = {key: method["threshold"] for key, (_, method) in runs.items()}
    budget = ai_run["max_mixed_validation_false_positives"]
    validation, validation_pages = read_split(data / "mixed-pages-6000", "val_mixed", mixed["files"], mixed["rows"])
    rf, rules = load_scores("val_mixed", validation, runs, ordinary)
    labels = validation["label"].to_numpy()

    candidates = []
    for rf_high, rule_high in product(AI_HIGH_CANDIDATES, RULE_HIGH_CANDIDATES):
        high = {"random_forest": rf_high, "manual_rules": rule_high}
        if any(high[key] <= ordinary[key] for key in high):
            continue
        alert = counts(labels, classify(rf, rules, ordinary, high))["alert"]
        if alert["normal"] <= budget:
            candidates.append((alert["phishing"], -alert["normal"], rf_high, rule_high))
    if not candidates:
        raise ValueError("No pair of high thresholds meets the false-alarm budget.")
    _, _, rf_high, rule_high = max(candidates)
    high = {"random_forest": rf_high, "manual_rules": rule_high}

    external, external_pages = read_split(
        data / "external-validation-1000", "val_external", inputs["external_files"], 1000
    )
    if set(validation_pages["site_group"]) & set(external_pages["site_group"]):
        raise ValueError("Mixed validation and external evaluation must have disjoint websites.")

    record = {
        "method": "random_forest_v3_and_rule_v3",
        "ordinary_thresholds": ordinary,
        "high_thresholds": high,
        "high_threshold_candidates": {"random_forest": AI_HIGH_CANDIDATES, "manual_rules": RULE_HIGH_CANDIDATES},
        "max_mixed_normal_alerts": budget,
        "selection": "maximize phishing alerts, then minimize benign alerts, then prefer higher thresholds",
        "input_run_sha256": {"ai_v3": sha256(rf_path), "rule_v3": sha256(rule_path)},
        "implementation_sha256": sha256(Path(__file__)),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".hybrid-v3-", dir=output.parent) as temporary:
        result_dir = Path(temporary) / "run"
        result_dir.mkdir()
        for split, frame, pages, split_scores in (
            ("val_mixed", validation, validation_pages, (rf, rules)),
            ("val_external", external, external_pages, load_scores("val_external", external, runs, ordinary)),
        ):
            decisions = classify(*split_scores, ordinary, high)
            labels = frame["label"].to_numpy()
            group_column = "page_type" if "page_type" in pages else "path_type"
            predictions = result_dir / f"{split}_predictions_hybrid_v3.csv"
            pd.DataFrame({
                "url": frame["url"], "decision": decisions,
                "random_forest_score": split_scores[0], "manual_rule_score": split_scores[1],
            }).to_csv(predictions, index=False)
            record[split] = {
                "counts": counts(labels, decisions),
                "groups": {
                    str(group): counts(labels[rows.index], decisions[rows.index])
                    for group, rows in pages.groupby(group_column)
                },
                "predictions_sha256": sha256(predictions),
            }
        (result_dir / "run_metrics.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        result_dir.rename(output)
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=PROJECT_ROOT / "data")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        record = run(args.data_dir, args.output)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    print("High thresholds:", record["high_thresholds"])
    for split in ("val_mixed", "val_external"):
        print(split, record[split]["counts"])


if __name__ == "__main__":
    main()
