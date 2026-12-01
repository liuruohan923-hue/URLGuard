"""Apply a saved URLGuard AI model to a CSV containing a url column."""

import argparse
from pathlib import Path

import joblib
import pandas as pd

from src_ml.model import phishing_scores


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True, help="Local trusted .joblib model")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    frame = pd.read_csv(args.input, usecols=["url"], dtype={"url": str}, keep_default_na=False)
    if frame.empty or frame["url"].str.strip().eq("").any() or not frame["url"].is_unique:
        parser.error("The input must contain at least one URL and no empty or duplicate URLs.")
    model = joblib.load(args.model)
    scores = phishing_scores(model["pipeline"], frame["url"].tolist())
    predictions = pd.DataFrame(
        {"url": frame["url"], "pred_label": (scores >= model["threshold"]).astype(int), "score": scores}
    )
    with args.output.open("x", encoding="utf-8", newline="") as handle:
        predictions.to_csv(handle, index=False)


if __name__ == "__main__":
    main()
