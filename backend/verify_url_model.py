"""
verify_url_model.py
-------------------
MLOps Quality Gate for PhishGuard AI's 1.2M+ Hybrid URL Model.
Validates model integrity, size (< 45 MB for GitHub), held-out metrics,
real-world .uz / global inference, and optionally writes a GitHub Step Summary.
"""

import os
import sys
from pathlib import Path

import joblib

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

import ml_url_model
from url_features import extract_features

MODEL_PATH = BACKEND_DIR.parent / "models" / "url_model.pkl"

BENCHMARK_CASES = [
    ("https://kun.uz/uz/news/2026/12/03/toshkentda-yangi-loyiha", False),
    ("https://my.gov.uz/uz/service/123", False),
    ("https://www.google.com/search?q=cybersecurity", False),
    ("https://github.com/RusiMa12/Phishguard-ai", False),
    ("https://payme-bonus-2026.xyz/login", True),
    ("https://click-verify-card.top/auth", True),
    ("https://uzum-aksiya.click/win", True),
    ("http://185.234.12.77/payme/login", True),
    ("https://xn--pyme-e3d.uz/login", True),
    ("https://soliq-qarzdorlik.site/tolov", True),
]


def main() -> int:
    if not MODEL_PATH.exists():
        print(f"[FAIL] Model not found: {MODEL_PATH}")
        return 1

    size_mb = MODEL_PATH.stat().st_size / (1024 * 1024)
    bundle = joblib.load(MODEL_PATH)
    metrics = bundle.get("metrics", {})

    acc = float(metrics.get("accuracy", 0.0))
    prec = float(metrics.get("precision", 0.0))
    rec = float(metrics.get("recall", 0.0))
    f1 = float(metrics.get("f1_score", 0.0))
    auc = float(metrics.get("roc_auc", 0.0))
    train_n = int(metrics.get("train_set_size", 0))
    test_n = int(metrics.get("test_set_size", 0))

    print(f"Model Size: {size_mb:.2f} MB")
    print(f"Corpus:     {train_n + test_n:,} rows (train={train_n:,}, test={test_n:,})")
    print(f"Metrics:    Acc={acc:.4f} | Prec={prec:.4f} | Rec={rec:.4f} | F1={f1:.4f} | AUC={auc:.4f}")

    # Enforce MLOps quality gates
    if size_mb > 45.0:
        print(f"[FAIL] Model exceeds 45 MB GitHub limit ({size_mb:.2f} MB)")
        return 1
    if acc < 0.85 or auc < 0.90:
        print(f"[FAIL] Quality gate failed: Acc={acc:.4f} (<0.85) or AUC={auc:.4f} (<0.90)")
        return 1

    # Inference sanity checks
    passed = 0
    for url, expected_phish in BENCHMARK_CASES:
        prob = ml_url_model.predict_probability(extract_features(url))
        if prob is None:
            print(f"[FAIL] Model returned None for {url}")
            return 1
        got_phish = prob >= 0.5
        ok = got_phish == expected_phish
        if ok:
            passed += 1
        tag = "OK  " if ok else "MISS"
        print(f"  [{tag}] p={prob*100:5.1f}% exp={'PHISH' if expected_phish else 'SAFE '} {url}")

    print(f"Benchmark: {passed}/{len(BENCHMARK_CASES)}")
    if passed < len(BENCHMARK_CASES) - 1:
        print("[FAIL] Too many benchmark misses.")
        return 1

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write("## PhishGuard AI — Weekly MLOps Retrain Report\n\n")
            sf.write(f"- **Dataset Size:** `{train_n + test_n:,}` real URLs (`{train_n:,}` train / `{test_n:,}` test)\n")
            sf.write(f"- **Accuracy:** `{acc * 100:.2f}%`\n")
            sf.write(f"- **Precision:** `{prec * 100:.2f}%` | **Recall:** `{rec * 100:.2f}%` | **F1:** `{f1 * 100:.2f}%`\n")
            sf.write(f"- **ROC-AUC:** `{auc:.4f}`\n")
            sf.write(f"- **Model Size:** `{size_mb:.2f} MB`\n")
            sf.write(f"- **Real `.uz` & Global Benchmark:** `{passed}/{len(BENCHMARK_CASES)}`\n")

    print("[PASS] MLOps Quality Gate PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
