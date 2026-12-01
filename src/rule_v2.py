"""Score URLs using the location-aware manual rules."""

from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import urlsplit

from src.data_loader import load_dataset
from src.detector import URLRuleDetector
from src.evaluate import predict_frame
from src.features import _ensure_scheme, suspicious_keyword_hits
from src.rules import PROJECT_ROOT

V2_CONFIG_PATH = PROJECT_ROOT / "config" / "rules_v2.yaml"


class RuleV2Detector(URLRuleDetector):
    def __init__(self, config_path: str | Path = V2_CONFIG_PATH) -> None:
        super().__init__(config_path)

    def features(self, url: str) -> dict[str, int | float | bool]:
        features = super().features(url)
        parsed = urlsplit(_ensure_scheme(url))
        host = (parsed.hostname or "").lower().rstrip(".")
        return {
            **features,
            "has_userinfo": parsed.username is not None,
            "double_slash_in_path": "//" in parsed.path,
            "hostname_hyphen_count": host.count("-"),
            "hostname_keyword_hits": suspicious_keyword_hits(host, self.keywords),
            "is_free_hosting_subdomain": any(
                host.endswith("." + suffix) for suffix in self.hosting
            ),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", choices=["v1", "v2"], default="v2")
    parser.add_argument("--input", type=Path, required=True, help="CSV with url,label")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    frame = load_dataset(args.input)
    if not frame["url"].is_unique:
        parser.error("Input URLs must be unique.")
    detector = URLRuleDetector() if args.version == "v1" else RuleV2Detector()
    scores = predict_frame(frame, detector)
    with args.output.open("x", encoding="utf-8", newline="") as handle:
        scores[["url", "pred_label", "score", "triggered"]].to_csv(handle, index=False)


if __name__ == "__main__":
    main()
