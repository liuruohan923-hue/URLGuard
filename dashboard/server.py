"""Run the independent URLGuard detection panel on localhost."""

import argparse
import hashlib
import json
import logging
from math import isfinite
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import joblib

from dashboard.inspection import inspect_features
from src.detector import URLRuleDetector
from src.features import _ensure_scheme
from src.rule_v2 import RuleV2Detector
from src.rule_v3 import CALIBRATION_PATH, RuleV3Detector
from src_ml.hybrid_v3 import classify
from src_ml.model import phishing_scores

ROOT = Path(__file__).resolve().parent.parent
STATIC = Path(__file__).with_name("static")
STATIC_ROUTES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
    "/favicon.png": ("favicon.png", "image/png"),
}

# Paths and metadata come from the individual training runs.
MODEL_RUNS = {
    "lr": {
        "v1": ("member2-v1/results", ("models", "logistic_regression"), None),
        "v2": ("member2-v2/logistic-regression", (), "ai_v2_lr"),
        "v3": ("member2-v3/mixed-run", ("methods", "ai_v3_lr"), None),
    },
    "rf": {
        "v1": ("member2-v1/results", ("models", "random_forest"), None),
        "v2": ("member2-v2/provisional", ("ai_v2_rf",), "ai_v2_rf"),
        "v3": ("member2-v3/mixed-run", ("methods", "ai_v3_rf"), None),
    },
}
RULE_TYPES = {"v1": URLRuleDetector, "v2": RuleV2Detector, "v3": RuleV3Detector}
DEFAULT_VERSIONS = {"rules": "v2", "lr": "v3", "rf": "v3"}
HYBRID_MODES = {
    "rf_rules": ("rf", "random_forest", "ai_v3_rf"),
    "lr_rules": ("lr", "logistic_regression", "ai_v3_lr"),
}
HYBRID_REPORT = ROOT / "reports" / "dashboard-detection-metrics.json"
MAX_URL = 4096

ERROR_MESSAGES = {
    "url_required": "请输入要检测的网址。",
    "url_too_long": f"网址长度请控制在 {MAX_URL} 个字符以内。",
    "url_characters": "网址包含无效字符。",
    "url_format": "网址格式无效，请检查主机名和端口。",
    "url_scheme": "请输入有效的 HTTP 或 HTTPS 网址。",
    "invalid_request": "请提交有效的检测请求。",
    "invalid_versions": "请选择每种检测方法的有效版本。",
    "invalid_mode": "请选择有效的检测模式。",
    "scan_failed": "检测失败，请重试。",
}


class ScanError(ValueError):
    def __init__(self, code):
        super().__init__(ERROR_MESSAGES[code])
        self.code = code


def parse_url(raw):
    if not isinstance(raw, str) or not raw.strip():
        raise ScanError("url_required")
    url = raw.strip()
    if len(url) > MAX_URL:
        raise ScanError("url_too_long")
    if any(char.isspace() or ord(char) < 32 or 0xD800 <= ord(char) <= 0xDFFF for char in url):
        raise ScanError("url_characters")
    try:
        parsed = urlsplit(_ensure_scheme(url))
        port = parsed.port
    except ValueError as error:
        raise ScanError("url_format") from error
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.hostname.strip(".") == "" or port == 0:
        raise ScanError("url_scheme")
    if url.startswith("//") or ("://" not in url and parsed.netloc.endswith(":")):
        raise ScanError("url_format")
    return url


def load_model(data_dir, spec):
    path, keys, threshold_key = spec
    folder = data_dir / path
    record = json.loads((folder / "run_metrics.json").read_text(encoding="utf-8"))
    entry = record
    for key in keys:
        entry = entry[key]
    threshold = record["methods"][threshold_key]["threshold"] if threshold_key else entry["threshold"]
    model_file = folder / entry["model"]
    with model_file.open("rb") as handle:
        if hashlib.file_digest(handle, "sha256").hexdigest() != entry["model_sha256"]:
            raise ValueError(f"模型文件的 SHA-256 校验失败：{model_file}")
        handle.seek(0)
        model = joblib.load(handle)
    if model["threshold"] != threshold:
        raise ValueError(f"模型阈值与运行记录不一致：{model_file}")
    return {**model, "artifact_sha256": entry["model_sha256"]}


def load_hybrids(models):
    report = json.loads(HYBRID_REPORT.read_text(encoding="utf-8"))
    rule_sha256 = hashlib.sha256(CALIBRATION_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    rules = report["methods"]["rule_v3"]
    if rules["artifact_sha256"] != rule_sha256:
        raise ValueError("Hybrid evaluation does not match the local Rule-v3 rules.")
    hybrids = {}
    for mode, (kind, ai_key, method_key) in HYBRID_MODES.items():
        model = report["methods"][method_key]
        hybrid = report["hybrids"][ai_key]
        ordinary, high = hybrid["ordinary_thresholds"], hybrid["high_thresholds"]
        if (
            model["artifact_sha256"] != models[kind]["v3"]["artifact_sha256"]
            or ordinary != {ai_key: model["threshold"], "manual_rules": rules["threshold"]}
            or high.keys() != ordinary.keys()
            or any(not isfinite(high[key]) or not isfinite(ordinary[key]) or high[key] <= ordinary[key]
                   for key in ordinary)
        ):
            raise ValueError(f"Hybrid evaluation does not match the local {method_key} model.")
        hybrids[mode] = (ordinary, high)
    return hybrids


class Panel:
    def __init__(self, data_dir):
        self.rules = {version: detector() for version, detector in RULE_TYPES.items()}
        self.rule_scales = {
            version: max(detector.threshold, 1, sum(
                max(float(rule["weight"]), 0)
                for rule in detector.config["rules"]
                if rule.get("enabled", True) is not False
            ))
            for version, detector in self.rules.items()
        }
        self.models = {
            kind: {version: load_model(data_dir, spec) for version, spec in options.items()}
            for kind, options in MODEL_RUNS.items()
        }
        self.hybrids = load_hybrids(self.models)

    def scan(self, data):
        if not isinstance(data, dict):
            raise ScanError("invalid_request")
        url = parse_url(data.get("url"))
        mode = data.get("mode", "vote")
        if not isinstance(mode, str) or (mode != "vote" and mode not in HYBRID_MODES):
            raise ScanError("invalid_mode")
        hybrid = self.hybrids.get(mode)
        if hybrid:
            ai_kind, ai_key, _ = HYBRID_MODES[mode]
            requested = {"rules": "v3", ai_kind: "v3"}
        else:
            requested = data.get("versions", DEFAULT_VERSIONS)
            options = {"rules": self.rules, **self.models}
            if not isinstance(requested, dict) or requested.keys() != options.keys() or any(
                not isinstance(version, str) or version not in options[kind]
                for kind, version in requested.items()
            ):
                raise ScanError("invalid_versions")
        rules = self.rules[requested["rules"]]
        rule_result = rules.detect(url)
        methods = {
            "rules": {
                "version": requested["rules"],
                "score": rule_result["score"],
                "scale": self.rule_scales[requested["rules"]],
                "threshold": rule_result["threshold"],
                "phishing": rule_result["label"] == "phishing",
            },
        }
        for kind, versions in self.models.items():
            if kind not in requested:
                continue
            version = requested[kind]
            model = versions[version]
            probability = float(phishing_scores(model["pipeline"], [url])[0])
            methods[kind] = {
                "version": version,
                "score": probability,
                "threshold": model["threshold"],
                "phishing": probability >= model["threshold"],
            }
        decision = None
        if hybrid:
            ordinary, high = hybrid
            for kind, key in (("rules", "manual_rules"), (ai_kind, ai_key)):
                method = methods[kind]
                method["threshold"] = ordinary[key]
                method["high_threshold"] = high[key]
                method["phishing"] = method["score"] >= ordinary[key]
            decision = classify(methods[ai_kind]["score"], rule_result["score"], ordinary, high, ai_key).item()
        votes = sum(method["phishing"] for method in methods.values())
        features, parts = inspect_features(url, rule_result, rules)
        return {
            "url": url, "methods": methods, "features": features, "parts": parts,
            "mode": mode, "decision": decision, "votes": votes,
            "phishing": decision == "alert" if hybrid else votes >= 2,
        }


class Handler(BaseHTTPRequestHandler):
    def _allowed_host(self):
        host = self.headers.get("Host", "")
        return host in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}

    def _send(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, data):
        self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _scan_error(self, status, code, **details):
        self._json(status, {"code": code, "error": ERROR_MESSAGES[code], **details})

    def do_GET(self):
        route = STATIC_ROUTES.get(self.path)
        if not self._allowed_host() or route is None:
            self._json(404, {"error": "未找到页面。"})
            return
        name, mime = route
        self._send(200, (STATIC / name).read_bytes(), mime)

    def do_POST(self):
        if not self._allowed_host() or self.path != "/api/scan":
            self._json(404, {"error": "未找到接口。"})
            return
        if self.headers.get_content_type() != "application/json":
            self._scan_error(415, "invalid_request")
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= 65536:
                raise ValueError
            data = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeError):
            self._scan_error(400, "invalid_request")
            return
        try:
            result = self.server.panel.scan(data)
        except ScanError as error:
            details = {"limit": MAX_URL} if error.code == "url_too_long" else {}
            self._scan_error(400, error.code, **details)
            return
        except Exception:
            logging.exception("URLGuard inference failed")
            self._scan_error(500, "scan_failed")
            return
        self._json(200, result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data")
    args = parser.parse_args()
    try:
        panel = Panel(args.data_dir)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"无法加载本地模型：{error}\n请检查 dashboard/README.md 中的模型文件。\n")
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.panel = panel
        print(f"URLGuard · http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
