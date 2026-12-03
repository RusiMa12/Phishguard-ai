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
CUSTOM_CSV = DATASET_DIR / "custom_urls.csv"
_LOCK = threading.Lock()


def _normalize(url: str) -> str:
    s = str(url or "").strip()
    s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)
    return s.rstrip("/")


def record_url_feedback(url: str, label: int, source: str = "web") -> Dict[str, Any]:
    norm = _normalize(url)
    if not norm or len(norm) > 1024:
        raise ValueError("Invalid URL for feedback")
    if label not in (0, 1):
        raise ValueError("Label must be 0 (safe) or 1 (phishing)")

    with _LOCK:
        DATASET_DIR.mkdir(parents=True, exist_ok=True)
        existing: Dict[str, int] = {}
        if CUSTOM_CSV.exists():
            with open(CUSTOM_CSV, "r", encoding="utf-8", errors="ignore", newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    u = _normalize(row.get("url", ""))
                    lbl = row.get("label", "")
                    if u and lbl in ("0", "1"):
                        existing[u] = int(lbl)

        existing[norm] = int(label)

        with open(CUSTOM_CSV, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["url", "label"])
            for u, lbl in existing.items():
                writer.writerow([u, lbl])

        total = len(existing)

    return {
        "status": "saved",
        "url": norm,
        "label": int(label),
        "source": source,
        "total_custom_samples": total,
        "message": "Rahmat! Fikringiz Active Learning bazasiga (custom_urls.csv) saqlandi.",
    }
