"""Rule matching and scoring (config-driven, no network)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.detector import URLRuleDetector
from src.rules import evaluate_rules, load_rules_config, rule_matches

MINI_CONFIG = {
    "threshold": 50.0,
    "rules": [
        {
            "name": "ip_host",
            "description": "IP host",
            "feature": "host_is_ip",
            "when": True,
            "weight": 30,
        },
        {
            "name": "long_url",
            "description": "long",
            "feature": "url_length",
            "op": ">",
            "value": 75,
            "weight": 10,
        },
        {
            "name": "disabled",
            "description": "off",
            "feature": "host_is_ip",
            "when": True,
            "weight": 99,
            "enabled": False,
        },
    ],
}


class TestRuleMatches(unittest.TestCase):
    def test_when_true(self) -> None:
        rule = {"when": True}
        self.assertTrue(rule_matches(True, rule))
        self.assertFalse(rule_matches(False, rule))

    def test_when_false(self) -> None:
        rule = {"when": False}
        self.assertTrue(rule_matches(False, rule))
        self.assertFalse(rule_matches(True, rule))

    def test_numeric_ops(self) -> None:
        self.assertTrue(rule_matches(80, {"op": ">", "value": 75}))
        self.assertFalse(rule_matches(75, {"op": ">", "value": 75}))
        self.assertTrue(rule_matches(2, {"op": ">=", "value": 2}))


class TestEvaluateRules(unittest.TestCase):
    def test_sums_triggered_weights(self) -> None:
        features = {"host_is_ip": True, "url_length": 10}
        score, triggered = evaluate_rules(features, MINI_CONFIG)
        self.assertEqual(score, 30.0)
        self.assertEqual([r["name"] for r in triggered], ["ip_host"])

    def test_skips_disabled_rules(self) -> None:
        features = {"host_is_ip": True, "url_length": 10}
        _, triggered = evaluate_rules(features, MINI_CONFIG)
        self.assertNotIn("disabled", [r["name"] for r in triggered])

    def test_unknown_feature_raises(self) -> None:
        with self.assertRaises(KeyError):
            evaluate_rules({}, MINI_CONFIG)


class TestLoadRealConfig(unittest.TestCase):
    def test_shipped_yaml_loads(self) -> None:
        config = load_rules_config()
        self.assertGreaterEqual(len(config["rules"]), 10)
        self.assertLessEqual(len(config["rules"]), 16)
        features_used = {rule["feature"] for rule in config["rules"]}
        self.assertEqual(len(features_used), len(config["rules"]))


class TestDetector(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.detector = URLRuleDetector()

    def test_benign_example_com(self) -> None:
        result = self.detector.detect("https://example.com/")
        self.assertEqual(result["label"], "legitimate")
        self.assertLess(result["score"], result["threshold"])

    def test_phishing_like_url_triggers_rules(self) -> None:
        url = "http://192.168.1.1/paypal-login.verify-account.tk/"
        result = self.detector.detect(url)
        self.assertGreaterEqual(result["score"], result["threshold"])
        self.assertEqual(result["label"], "phishing")
        names = {rule["name"] for rule in result["triggered_rules"]}
        self.assertIn("ip_host", names)
        self.assertIn("brand_spoof", names)

    def test_custom_config_threshold(self) -> None:
        yaml_text = """
threshold: 1000
wordlists:
  brands: config/brands.txt
  suspicious_tlds: config/suspicious_tlds.txt
  url_shorteners: config/url_shorteners.txt
  keywords: config/suspicious_keywords.txt
rules:
  - name: ip_host
    description: ip
    feature: host_is_ip
    when: true
    weight: 30
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.yaml"
            path.write_text(yaml_text, encoding="utf-8")
            detector = URLRuleDetector(config_path=path)
            result = detector.detect("http://192.168.1.1/")
        self.assertEqual(result["label"], "legitimate")
        self.assertEqual(result["threshold"], 1000.0)


if __name__ == "__main__":
    unittest.main()
