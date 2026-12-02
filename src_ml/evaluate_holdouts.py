"""Audit and score frozen URLGuard holdouts. Output aggregate metrics only."""
from __future__ import annotations

import argparse
from datetime import datetime
import json
from pathlib import Path
import runpy
import sys
from zoneinfo import ZoneInfo


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--project", type=Path, default=Path(__file__).resolve().parents[1])
    cli.add_argument("--freeze", type=Path, required=True)
    cli.add_argument("--psl", type=Path, required=True)
    cli.add_argument("--extension", type=Path, required=True)
    cli.add_argument("--extension-pages", type=Path, required=True)
    cli.add_argument("--original", type=Path)
    cli.add_argument("--original-sha256")
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    sys.path.insert(0, str(args.project.resolve()))

    import pandas as pd
    from dashboard.server import Panel
    from src.data_loader import load_dataset
    from src.evaluate import compute_metrics
    from src.features import _ensure_scheme
    from src_ml.hybrid_v3 import classify, counts
    from src_ml.model import phishing_scores
    from src_ml.train import sha256
    from src_ml.train_v2 import checked_file

    if args.output.exists():
        cli.error("Output already exists.")
    root = args.project.resolve()
    freeze = json.loads(args.freeze.read_text(encoding="utf-8"))
    report = checked_file(root / "reports/dashboard-detection-metrics.json", freeze["validation_report_sha256"])
    pinned_psl = checked_file(args.psl, freeze["psl_sha256"])
    source_tool = root / "data/external-validation-1000/build_external_validation.py"
    website_groups = runpy.run_path(str(source_tool))["WebsiteGroups"](pinned_psl)

    def index(frame, name):
        rows = [website_groups.row(_ensure_scheme(url), 0, "", "", "") for url in frame["url"]]
        if any(row is None for row in rows):
            raise ValueError(f"At least one invalid URL in {name}; audit stopped.")
        return {
            "exact_url": set(frame["url"]),
            "canonical_url": {row["canonical"] for row in rows},
            "site_group": {row["site_group"] for row in rows},
        }, [row["site_group"] for row in rows]

    def overlap(first, second):
        return {metric: len(values & second[metric]) for metric, values in first.items()}

    development = {}
    for file, digest in freeze["development_csv_sha256"].items():
        frame = load_dataset(checked_file(root / file, digest))
        development[file], _ = index(frame, file)

    ext_config = freeze["extension"]
    extension = load_dataset(checked_file(args.extension, ext_config["sha256"]))
    ext_metadata = pd.read_csv(checked_file(args.extension_pages, ext_config["metadata_sha256"]))
    ext_index, ext_site_groups = index(extension, "extension")
    if (
        extension["label"].value_counts().to_dict() != {0: ext_config["normal"]}
        or not extension["url"].equals(ext_metadata["url"])
        or ext_site_groups != ext_metadata["site_group"].tolist()
        or len(ext_index["site_group"]) != ext_config["site_groups"]
        or ext_metadata["page_type"].value_counts().to_dict() != ext_config["by_page_type"]
    ):
        raise ValueError("The extension holdout does not match its frozen metadata.")
    holdouts = {"extension": (extension, ext_metadata, ext_index, sha256(args.extension))}
    if args.original:
        path = checked_file(args.original, args.original_sha256) if args.original_sha256 else args.original
        original = load_dataset(path)
        expected = {int(key): value for key, value in freeze["original_expected_labels"].items()}
        if original["label"].value_counts().to_dict() != expected:
            raise ValueError("The original holdout does not match the expected class counts.")
        original_index, _ = index(original, "original")
        holdouts["original"] = (original, None, original_index, sha256(path))

    audits = {}
    for split, (frame, _, lookup, digest) in holdouts.items():
        if any(len(lookup[key]) != len(frame) for key in ("exact_url", "canonical_url")):
            raise ValueError(f"Duplicate holdout URLs in {split}.")
        cross = {name: overlap(lookup, dev) for name, dev in development.items()}
        if any(any(values.values()) for values in cross.values()):
            affected = {name: values for name, values in cross.items() if any(values.values())}
            raise ValueError(f"Holdout isolation check failed for {split}: {affected}")
        audits[split] = {"sha256": digest, "site_groups": len(lookup["site_group"]), "against_development": cross}
    pairwise = overlap(holdouts["original"][2], ext_index) if args.original else None
    if pairwise is not None and any(pairwise.values()):
        raise ValueError(f"The two holdouts share samples or website groups: {pairwise}")

    panel = Panel(root / "data")
    for name, frozen in freeze["methods"].items():
        if name.startswith("ai_"):
            _, version, kind = name.split("_")
            current = panel.models[kind][version]["artifact_sha256"]
        else:
            version = name.split("_")[1]
            rule_path = panel.rules[version].config_path if version != "v3" else root / "reports/rule-v3-calibration.json"
            current = sha256(rule_path)
        if current != frozen["artifact_sha256"]:
            raise ValueError(f"Frozen artifact does not match {name}.")

    results = {}
    for split, (frame, meta, _, _) in holdouts.items():
        labels = frame["label"].to_numpy()
        urls = frame["url"].tolist()
        scores = {}
        methods = {}
        for name, spec in freeze["methods"].items():
            if name.startswith("ai_"):
                _, version, kind = name.split("_")
                values = phishing_scores(panel.models[kind][version]["pipeline"], urls)
            else:
                detector = panel.rules[name.split("_")[1]]
                values = pd.Series([detector.detect(url)["score"] for url in urls]).to_numpy()
            scores[name] = values
            calls = values >= spec["threshold"]
            if split == "original":
                methods[name] = compute_metrics(labels, calls.astype(int))
            else:
                methods[name] = {
                    "false_positives": int(calls.sum()), "normal": len(frame),
                    "fpr": float(calls.mean()),
                    "by_page_type": {
                        str(group): {"false_positives": int(calls[rows.index].sum()), "normal": len(rows)}
                        for group, rows in meta.groupby("page_type")
                    },
                }
        hybrids = {}
        for ai_key, name in (("random_forest", "ai_v3_rf"), ("logistic_regression", "ai_v3_lr")):
            spec = freeze["hybrids"][ai_key]
            decisions = classify(scores[name], scores["rule_v3"], spec["ordinary_thresholds"], spec["high_thresholds"], ai_key)
            hybrids[ai_key] = {"overall": counts(labels, decisions)}
            if meta is not None:
                hybrids[ai_key]["by_page_type"] = {
                    str(group): counts(labels[rows.index], decisions[rows.index])
                    for group, rows in meta.groupby("page_type")
                }
        results[split] = {"rows": len(frame), "methods": methods, "hybrids": hybrids}

    record = {
        "run_at": datetime.now(ZoneInfo("Asia/Shanghai")).isoformat(timespec="seconds"),
        "freeze_sha256": sha256(args.freeze), "validation_report_sha256": sha256(report),
        "original_status": "audited_and_scored" if args.original else "awaiting_original_holdout_file",
        "holdout_pairwise_overlap": pairwise, "audits": audits, "results": results,
    }
    with args.output.open("x", encoding="utf-8") as file:
        json.dump(record, file, ensure_ascii=False, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()
