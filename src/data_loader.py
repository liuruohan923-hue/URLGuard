"""CSV loading only. Detection logic lives in ``detector`` / ``rules``."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

URL_COLUMNS = ("url", "link", "uri", "href")
LABEL_COLUMNS = ("label", "class", "y", "target", "type")

POSITIVE_LABELS = frozenset(
    {"phishing", "phish", "malicious", "bad", "1", "true", "yes"}
)
NEGATIVE_LABELS = frozenset(
    {"legitimate", "legit", "benign", "good", "ham", "0", "false", "no"}
)


class DatasetError(ValueError):
    """User-facing dataset format / path errors."""


def normalize_label(value: object) -> int:
    """Map a raw label to 1 (phishing) or 0 (legitimate)."""
    if isinstance(value, (int, float)) and value in (0, 1):
        return int(value)
    text = str(value).strip().lower()
    if text in POSITIVE_LABELS:
        return 1
    if text in NEGATIVE_LABELS:
        return 0
    raise DatasetError(
        f"Unrecognized label {value!r}. "
        "Use phishing/legitimate (or 1/0)."
    )


def _pick_column(columns: list[str], aliases: tuple[str, ...], kind: str) -> str:
    lowered = {name.lower().strip(): name for name in columns}
    for alias in aliases:
        if alias in lowered:
            return lowered[alias]
    raise DatasetError(
        f"CSV has no {kind} column. Expected one of {list(aliases)}; "
        f"found {list(columns)}."
    )


def load_dataset(path: str | Path) -> pd.DataFrame:
    """Read a CSV and return columns ``url`` (str) and ``label`` (0/1)."""
    csv_path = Path(path)
    if not csv_path.is_file():
        raise DatasetError(f"Dataset not found: {csv_path}")

    try:
        frame = pd.read_csv(csv_path)
    except pd.errors.EmptyDataError as exc:
        raise DatasetError(f"Dataset is empty: {csv_path}") from exc

    if frame.empty:
        raise DatasetError(f"Dataset has no rows: {csv_path}")

    url_col = _pick_column(list(frame.columns), URL_COLUMNS, "url")
    label_col = _pick_column(list(frame.columns), LABEL_COLUMNS, "label")

    out = pd.DataFrame(
        {
            "url": frame[url_col].astype(str).str.strip(),
            "label": frame[label_col].map(normalize_label),
        }
    )
    out = out[out["url"].ne("") & out["url"].ne("nan")]
    if out.empty:
        raise DatasetError(f"Dataset has no usable url rows: {csv_path}")
    return out.reset_index(drop=True)
