"""Use the location-aware Rule-v2 scores at the calibrated Rule-v3 threshold."""

import hashlib
import json
import math

from src.rule_v2 import V2_CONFIG_PATH, RuleV2Detector
from src.rules import PROJECT_ROOT

CALIBRATION_PATH = PROJECT_ROOT / "reports" / "rule-v3-calibration.json"


class RuleV3Detector(RuleV2Detector):
    def __init__(self) -> None:
        record = json.loads(CALIBRATION_PATH.read_text(encoding="utf-8"))
        base_config = V2_CONFIG_PATH.relative_to(PROJECT_ROOT).as_posix()
        config_bytes = V2_CONFIG_PATH.read_bytes().replace(b"\r\n", b"\n")
        config_sha256 = hashlib.sha256(config_bytes).hexdigest()
        threshold = float(record["threshold"])
        if (
            record["method"] != "rule_v3"
            or record["rule_config"] != base_config
            or record["rule_config_sha256"] != config_sha256
            or not math.isfinite(threshold)
        ):
            raise ValueError("Rule-v3 calibration does not match the saved Rule-v2 configuration.")

        super().__init__()
        self.threshold = threshold
        self.config["threshold"] = threshold
