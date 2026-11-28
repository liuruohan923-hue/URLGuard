"""Rule-based URL detector: string in, {score, label, triggered_rules} out."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from src.features import (
    default_brands,
    default_hosting,
    default_keywords,
    default_shorteners,
    default_tlds,
    extract_all_features,
    load_wordlist,
)
from src.rules import DEFAULT_CONFIG_PATH, PROJECT_ROOT, evaluate_rules, load_rules_config


def _resolve_wordlist(raw: str | None) -> Path | None:
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path


class URLRuleDetector:
    """Stateless per-URL scoring; wordlists and rules are loaded at init."""

    def __init__(self, config_path: str | Path | None = None) -> None:
        self.config_path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
        self.config = load_rules_config(self.config_path)
        self.threshold = float(self.config["threshold"])
        wordlists = self.config.get("wordlists") or {}

        brands_path = _resolve_wordlist(wordlists.get("brands"))
        tlds_path = _resolve_wordlist(wordlists.get("suspicious_tlds"))
        shorts_path = _resolve_wordlist(wordlists.get("url_shorteners"))
        keywords_path = _resolve_wordlist(wordlists.get("keywords"))
        hosting_path = _resolve_wordlist(wordlists.get("free_hosting"))

        self.brands = load_wordlist(brands_path) if brands_path else default_brands()
        self.tlds = (
            load_wordlist(tlds_path, strip_dot=True) if tlds_path else default_tlds()
        )
        self.shorteners = (
            load_wordlist(shorts_path, strip_dot=True)
            if shorts_path
            else default_shorteners()
        )
        self.hosting = (
            load_wordlist(hosting_path, strip_dot=True)
            if hosting_path
            else default_hosting()
        )
        if keywords_path and keywords_path.is_file():
            self.keywords = tuple(sorted(load_wordlist(keywords_path)))
        else:
            self.keywords = default_keywords()

    def features(self, url: str) -> dict[str, int | float | bool]:
        return extract_all_features(
            url,
            brands=self.brands,
            tlds=self.tlds,
            shorteners=self.shorteners,
            hosting=self.hosting,
            keywords=self.keywords,
        )

    def detect(self, url: str) -> dict[str, Any]:
        feats = self.features(url)
        score, triggered = evaluate_rules(feats, self.config)
        label = "phishing" if score >= self.threshold else "legitimate"
        return {
            "url": url,
            "score": score,
            "threshold": self.threshold,
            "label": label,
            "triggered_rules": triggered,
            "features": feats,
        }


def format_report(result: dict[str, Any]) -> str:
    lines = [
        f"URL:        {result['url']}",
        f"Score:      {result['score']:.1f}  (threshold = {result['threshold']:.1f})",
        f"Label:      {result['label']}",
        "",
    ]
    triggered = result["triggered_rules"]
    if not triggered:
        lines.append("Triggered rules: (none)")
        return "\n".join(lines)

    lines.append(f"Triggered rules ({len(triggered)}):")
    for rule in triggered:
        lines.append(f"  [+{rule['weight']:.0f}] {rule['name']}")
        lines.append(f"        {rule['description']}")
        lines.append(f"        {rule['feature']} = {rule['observed']!r}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.detector",
        description="Score a single URL with the transparent rule-based detector.",
    )
    parser.add_argument("url", help="URL string to inspect (not fetched)")
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to rules_config.yaml",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the raw result dict as JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    detector = URLRuleDetector(config_path=args.config)
    result = detector.detect(args.url)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    else:
        print(format_report(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
