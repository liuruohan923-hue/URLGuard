"""Evaluation metrics, CSV loader, and --demo / missing-file CLI behavior."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from src.data_loader import DatasetError, load_dataset, normalize_label
from src.evaluate import (
    DEMO_SAMPLES,
    compute_metrics,
    demo_frame,
    main,
    run_evaluation,
)
from src.detector import URLRuleDetector


class TestNormalizeLabel(unittest.TestCase):
    def test_aliases(self) -> None:
        self.assertEqual(normalize_label("phishing"), 1)
        self.assertEqual(normalize_label("LEGITIMATE"), 0)
        self.assertEqual(normalize_label(1), 1)
        self.assertEqual(normalize_label(0), 0)

    def test_unknown(self) -> None:
        with self.assertRaises(DatasetError):
            normalize_label("maybe")


class TestLoadDataset(unittest.TestCase):
    def test_reads_url_and_label(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "toy.csv"
            path.write_text(
                "url,label\nhttps://example.com/,legitimate\n"
                "http://192.168.0.1/login,phishing\n",
                encoding="utf-8",
            )
            frame = load_dataset(path)
        self.assertEqual(list(frame.columns), ["url", "label"])
        self.assertEqual(frame["label"].tolist(), [0, 1])

    def test_missing_file(self) -> None:
        with self.assertRaises(DatasetError):
            load_dataset("/no/such/dataset.csv")


class TestComputeMetrics(unittest.TestCase):
    def test_perfect_and_fpr(self) -> None:
        metrics = compute_metrics([0, 0, 1, 1], [0, 0, 1, 1])
        self.assertEqual(metrics["accuracy"], 1.0)
        self.assertEqual(metrics["fpr"], 0.0)
        self.assertEqual(metrics["tp"], 2)
        self.assertEqual(metrics["tn"], 2)

    def test_false_positive_rate(self) -> None:
        # one FP among two legitimate
        metrics = compute_metrics([0, 0, 1], [1, 0, 1])
        self.assertAlmostEqual(metrics["fpr"], 0.5)


class TestDemo(unittest.TestCase):
    def test_ten_handwritten_rows(self) -> None:
        self.assertEqual(len(DEMO_SAMPLES), 10)
        labels = {row["label"] for row in DEMO_SAMPLES}
        self.assertEqual(labels, {"phishing", "legitimate"})
        self.assertEqual(sum(1 for row in DEMO_SAMPLES if row["label"] == "phishing"), 5)

    def test_demo_runs_through_detector(self) -> None:
        scored, metrics = run_evaluation(demo_frame(), URLRuleDetector())
        self.assertEqual(int(metrics["n"]), 10)
        self.assertEqual(len(scored), 10)
        self.assertIn("pred_label", scored.columns)


class TestEvaluateCli(unittest.TestCase):
    def test_demo_exit_zero(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--demo"])
        self.assertEqual(code, 0)
        text = stdout.getvalue()
        self.assertIn("Accuracy:", text)
        self.assertIn("FPR:", text)
        self.assertIn("handwritten", text)

    def test_missing_csv_is_friendly(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main(["data/dataset.csv"])
        self.assertEqual(code, 2)
        err = stderr.getvalue()
        self.assertIn("Dataset not found", err)
        self.assertIn("--demo", err)

    def test_no_args_hints_usage(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main([])
        self.assertEqual(code, 2)
        self.assertIn("--demo", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
