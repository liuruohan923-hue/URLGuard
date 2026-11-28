"""Evaluate the rule detector on a CSV, or on built-in handwritten demo URLs."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.data_loader import DatasetError, load_dataset
from src.detector import URLRuleDetector
from src.rules import DEFAULT_CONFIG_PATH

# Hand-written fixtures to smoke-test the evaluation pipeline.
# Not a research corpus; do not cite these 10 rows as experimental data.
DEMO_SAMPLES: list[dict[str, str]] = [
    {"url": "https://www.google.com/", "label": "legitimate"},
    {"url": "https://www.paypal.com/signin", "label": "legitimate"},
    {"url": "https://github.com/python/cpython", "label": "legitimate"},
    {"url": "https://en.wikipedia.org/wiki/Phishing", "label": "legitimate"},
    {"url": "https://www.apple.com/", "label": "legitimate"},
    {
        "url": "http://192.168.1.1/paypal-login.verify-account.tk/",
        "label": "phishing",
    },
    {"url": "http://paypal-secure.xyz/login/verify", "label": "phishing"},
    {
        "url": "http://apple.com@malicious-site.tk/confirm/account",
        "label": "phishing",
    },
    {
        "url": "http://secure-https-paypal.top/update/account",
        "label": "phishing",
    },
    {"url": "http://bit.ly/paypal-verify-login", "label": "phishing"},
]

_MISSING_DATASET_HINT = """\
Dataset not found: {path}

This evaluator does not ship a phishing corpus. Put a CSV with columns
`url` and `label` (values: phishing / legitimate) at that path, or run
the built-in handwritten smoke test:

  python src/evaluate.py --demo
"""


def demo_frame() -> pd.DataFrame:
    from src.data_loader import normalize_label

    rows = [
        {"url": row["url"], "label": normalize_label(row["label"])}
        for row in DEMO_SAMPLES
    ]
    return pd.DataFrame(rows)


def predict_frame(frame: pd.DataFrame, detector: URLRuleDetector) -> pd.DataFrame:
    records: list[dict[str, Any]] = []
    for url in frame["url"].tolist():
        result = detector.detect(url)
        records.append(
            {
                "pred_label": 1 if result["label"] == "phishing" else 0,
                "pred_name": result["label"],
                "score": result["score"],
                "n_rules": len(result["triggered_rules"]),
                "triggered": ",".join(r["name"] for r in result["triggered_rules"]),
            }
        )
    preds = pd.DataFrame.from_records(records)
    return pd.concat([frame.reset_index(drop=True), preds], axis=1)


def compute_metrics(y_true: list[int] | pd.Series, y_pred: list[int] | pd.Series) -> dict[str, float]:
    y_true_list = list(y_true)
    y_pred_list = list(y_pred)
    matrix = confusion_matrix(y_true_list, y_pred_list, labels=[0, 1])
    tn, fp, fn, tp = (int(x) for x in matrix.ravel())
    denom = fp + tn
    fpr = (fp / denom) if denom else 0.0
    return {
        "accuracy": float(accuracy_score(y_true_list, y_pred_list)),
        "precision": float(
            precision_score(y_true_list, y_pred_list, pos_label=1, zero_division=0)
        ),
        "recall": float(
            recall_score(y_true_list, y_pred_list, pos_label=1, zero_division=0)
        ),
        "f1": float(f1_score(y_true_list, y_pred_list, pos_label=1, zero_division=0)),
        "fpr": float(fpr),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "n": len(y_true_list),
        "n_phishing": int(sum(y_true_list)),
        "n_legitimate": int(len(y_true_list) - sum(y_true_list)),
    }


def format_metrics(metrics: dict[str, float], source: str) -> str:
    lines = [
        f"Dataset:    {source}",
        f"N:          {int(metrics['n'])}  "
        f"(phishing={int(metrics['n_phishing'])}, "
        f"legitimate={int(metrics['n_legitimate'])})",
        "",
        f"Accuracy:   {metrics['accuracy']:.4f}",
        f"Precision:  {metrics['precision']:.4f}",
        f"Recall:     {metrics['recall']:.4f}",
        f"F1:         {metrics['f1']:.4f}",
        f"FPR:        {metrics['fpr']:.4f}",
        "",
        "Confusion matrix (rows=true, cols=pred):",
        "                pred_legit  pred_phish",
        f"  true_legit    {int(metrics['tn']):10d}  {int(metrics['fp']):10d}",
        f"  true_phish    {int(metrics['fn']):10d}  {int(metrics['tp']):10d}",
    ]
    return "\n".join(lines)


def format_rows(scored: pd.DataFrame) -> str:
    lines = ["", "Per-URL results:"]
    for _, row in scored.iterrows():
        true_name = "phishing" if int(row["label"]) == 1 else "legitimate"
        mark = "ok" if int(row["label"]) == int(row["pred_label"]) else "MISS"
        lines.append(
            f"  [{mark}] {row['pred_name']:11s}  score={row['score']:5.1f}  "
            f"true={true_name:11s}  {row['url']}"
        )
        if row["triggered"]:
            lines.append(f"         rules: {row['triggered']}")
    return "\n".join(lines)


def run_evaluation(
    frame: pd.DataFrame, detector: URLRuleDetector
) -> tuple[pd.DataFrame, dict[str, float]]:
    scored = predict_frame(frame, detector)
    metrics = compute_metrics(scored["label"], scored["pred_label"])
    return scored, metrics


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python src/evaluate.py",
        description=(
            "Evaluate the rule-based detector. Pass a CSV, or --demo for "
            "10 handwritten URLs (not a real dataset)."
        ),
    )
    parser.add_argument(
        "dataset",
        nargs="?",
        help="CSV with url and label columns (phishing / legitimate)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run on 10 built-in handwritten sample URLs",
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to rules_config.yaml",
    )
    parser.add_argument(
        "--show-rows",
        action="store_true",
        help="Print each URL's score and triggered rules",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.demo and args.dataset:
        print("Use either --demo or a CSV path, not both.", file=sys.stderr)
        return 2

    if not args.demo and not args.dataset:
        print(
            "Missing dataset path.\n\n"
            "  python src/evaluate.py data/dataset.csv\n"
            "  python src/evaluate.py --demo\n",
            file=sys.stderr,
        )
        return 2

    if args.demo:
        frame = demo_frame()
        source = "--demo (10 handwritten URLs; not a real corpus)"
        show_rows = True
    else:
        dataset_path = Path(args.dataset)
        if not dataset_path.is_file():
            print(_MISSING_DATASET_HINT.format(path=dataset_path), file=sys.stderr)
            return 2
        try:
            frame = load_dataset(dataset_path)
        except DatasetError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        source = str(dataset_path)
        show_rows = bool(args.show_rows)

    detector = URLRuleDetector(config_path=args.config)
    scored, metrics = run_evaluation(frame, detector)
    print(format_metrics(metrics, source))
    if show_rows:
        print(format_rows(scored))
    return 0


if __name__ == "__main__":
    sys.exit(main())
