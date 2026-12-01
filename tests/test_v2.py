import unittest

import numpy as np

from src.rule_v2 import RuleV2Detector
from src_ml.train_v2 import select_ai_threshold


class TestRuleV2(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = RuleV2Detector()

    def test_query_and_path_do_not_set_hostname_or_userinfo_flags(self) -> None:
        result = self.detector.detect(
            "https://example.com/login-change-password-page?user=a@example.com&next=https://example.com/"
        )
        triggered = {rule["name"] for rule in result["triggered_rules"]}
        self.assertTrue(triggered.isdisjoint({
            "suspicious_keywords", "many_hyphens", "at_symbol", "extra_double_slash",
        }))

    def test_structural_flags_still_match_correct_components(self) -> None:
        result = self.detector.detect("https://user@verify-login-a-b.example.com/x//y")
        triggered = {rule["name"] for rule in result["triggered_rules"]}
        self.assertTrue({
            "suspicious_keywords", "many_hyphens", "at_symbol", "extra_double_slash",
        }.issubset(triggered))

    def test_free_hosting_rule_targets_subdomains(self) -> None:
        self.detector.hosting = frozenset({"host.example.com"})
        child = self.detector.detect("https://tenant.host.example.com/")
        apex = self.detector.detect("https://host.example.com/")
        self.assertIn("free_hosting", {rule["name"] for rule in child["triggered_rules"]})
        self.assertNotIn("free_hosting", {rule["name"] for rule in apex["triggered_rules"]})


class TestAIThresholdV2(unittest.TestCase):
    def test_login_false_positives_take_priority_after_meeting_constraints(self) -> None:
        threshold, met = select_ai_threshold(
            np.array([1, 1, 0, 0]), np.array([0.9, 0.7, 0.8, 0.3]),
            np.array([0.8, 0.95]), np.array([True, False]), max_fp=1, min_tp=1,
        )
        self.assertTrue(met)
        self.assertEqual(threshold, 0.9)

    def test_fallback_maximizes_recall_under_budget(self) -> None:
        threshold, met = select_ai_threshold(
            np.array([1, 1, 0, 0]), np.array([0.9, 0.7, 0.8, 0.3]),
            np.array([0.8, 0.95]), np.array([True, False]), max_fp=0, min_tp=2,
        )
        self.assertFalse(met)
        self.assertEqual(threshold, 0.9)
