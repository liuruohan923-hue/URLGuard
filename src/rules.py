"""Load YAML rules and score a feature vector. No URL parsing here."""

from __future__ import annotations

import operator
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "rules_config.yaml"

_OPS = {
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
    "==": operator.eq,
    "eq": operator.eq,
    "!=": operator.ne,
    "ne": operator.ne,
}

REQUIRED_RULE_KEYS = ("name", "description", "weight", "feature")


def load_rules_config(path: str | Path | None = None) -> dict[str, Any]:
    config_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    with open(config_path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Rules config must be a mapping: {config_path}")
    if "threshold" not in data:
        raise ValueError("Rules config missing 'threshold'")
    if not data.get("rules"):
        raise ValueError("Rules config missing non-empty 'rules' list")
    for index, rule in enumerate(data["rules"]):
        _validate_rule(rule, index)
    data["_config_path"] = str(config_path.resolve())
    return data


def _validate_rule(rule: Any, index: int) -> None:
    if not isinstance(rule, dict):
        raise ValueError(f"Rule {index} is not a mapping")
    missing = [key for key in REQUIRED_RULE_KEYS if key not in rule]
    if missing:
        raise ValueError(f"Rule {index} missing keys: {missing}")
    has_when = "when" in rule
    has_op = "op" in rule and "value" in rule
    if not has_when and not has_op:
        raise ValueError(
            f"Rule {rule['name']!r} needs either 'when' or both 'op' and 'value'"
        )
    if "op" in rule and rule["op"] not in _OPS:
        raise ValueError(f"Rule {rule['name']!r} has unknown op {rule['op']!r}")


def rule_matches(observed: Any, rule: dict[str, Any]) -> bool:
    """Return True if the observed feature value satisfies the rule condition."""
    if "when" in rule:
        return bool(observed) is bool(rule["when"])
    compare = _OPS[rule["op"]]
    return bool(compare(observed, rule["value"]))


def evaluate_rules(
    features: dict[str, Any], config: dict[str, Any]
) -> tuple[float, list[dict[str, Any]]]:
    """Sum weights of matching enabled rules. Unknown feature names raise KeyError."""
    score = 0.0
    triggered: list[dict[str, Any]] = []
    for rule in config["rules"]:
        if rule.get("enabled", True) is False:
            continue
        name = rule["feature"]
        if name not in features:
            raise KeyError(f"Rule {rule['name']!r} refers to unknown feature {name!r}")
        observed = features[name]
        if not rule_matches(observed, rule):
            continue
        weight = float(rule["weight"])
        score += weight
        triggered.append(
            {
                "name": rule["name"],
                "description": rule["description"],
                "weight": weight,
                "feature": name,
                "observed": observed,
            }
        )
    return score, triggered
