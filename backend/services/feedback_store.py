"""
feedback_store.py
-----------------
Human-in-the-Loop Active Learning storage.
Persists user-verified URL corrections (Safe=0, Phishing=1) into
`dataset/custom_urls.csv` so weekly MLOps retraining learns from mistakes.
"""

import csv
from pathlib import Path
import re
import threading
from typing import Dict, Any

DATASET_DIR = Path(__file__).resolve().parent.parent.parent / "dataset"
DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
CUSTOM_CSV = DATASET_DIR / "custom_urls.csv"
PERSISTENT_CSV = DATA_DIR / "custom_urls_feedback.csv"
_LOCK = threading.Lock()


def _normalize(url: str) -> str:
    s = str(url or "").strip()
    s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)
    return s.rstrip("/")


def _load_csv(path: Path, existing: Dict[str, int]) -> None:
    if not path.exists():
        return
    with open(path, "r", encoding="utf-8", errors="ignore", newline="") as f:
        for row in csv.DictReader(f):
            u = _normalize(row.get("url", ""))
            lbl = row.get("label", "")
            if u and lbl in ("0", "1"):
                existing[u] = int(lbl)


def _write_csv(path: Path, existing: Dict[str, int]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        for u, lbl in existing.items():
            writer.writerow([u, lbl])


def record_url_feedback(url: str, label: int, source: str = "web") -> Dict[str, Any]:
    norm = _normalize(url)
    if not norm or len(norm) > 1024:
        raise ValueError("Invalid URL for feedback")
    if label not in (0, 1):
        raise ValueError("Label must be 0 (safe) or 1 (phishing)")

    with _LOCK:
        existing: Dict[str, int] = {}
        _load_csv(CUSTOM_CSV, existing)
        _load_csv(PERSISTENT_CSV, existing)

        existing[norm] = int(label)

        _write_csv(CUSTOM_CSV, existing)
        _write_csv(PERSISTENT_CSV, existing)

        total = len(existing)

    return {
        "status": "saved",
        "url": norm,
        "label": int(label),
        "source": source,
        "total_custom_samples": total,
        "message": "Rahmat! Fikringiz Active Learning bazasiga (custom_urls.csv) saqlandi.",
    }
