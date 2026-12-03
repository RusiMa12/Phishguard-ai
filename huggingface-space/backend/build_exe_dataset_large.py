"""
build_exe_dataset_large.py
--------------------------
Kengaytirilgan EXE/PE o'quv bazasini yaratadi (dataset/exe_dataset.csv).

  Xavfsiz (label=0): kompyuterdagi HAQIQIY imzolangan Windows PE fayllari
      (C:\\Windows\\System32, SysWOW64, Program Files) — faqat sarlavhasi
      o'qiladi (read-only), hech narsa ishga tushirilmaydi.

  Zararli (label=1): xavfsizlik nuqtai nazaridan haqiqiy zararli fayllar
      yuklab olinmaydi. Buning o'rniga 6 ta hujjatlashtirilgan malware oilasi
      (packed dropper, process injection RAT, ransomware, info-stealer,
      shellcode loader, imzosi o'g'irlangan/soxta DLL sideloader) PE
      xususiyatlari profilidan sintetik namunalar generatsiya qilinadi.
      Ba'zi profillar ataylab xavfsiz fayllarga o'xshatilgan (qiyin holatlar),
      model "oson" farqlarni yodlab olmasligi uchun.

Ishga tushirish:
    python build_exe_dataset_large.py --max-benign 3000
"""

import argparse
import csv
import os
import random
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

from exe_analyzer import parse_pe, exe_features_to_vector, EXE_ML_FEATURE_COLUMNS  # noqa: E402

OUTPUT_CSV = BACKEND_DIR.parent / "dataset" / "exe_dataset.csv"
MAX_FILE_BYTES = 30 * 1024 * 1024


def _candidate_dirs():
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    dirs = [windir / "System32", windir / "SysWOW64", windir]
    return [d for d in dirs if d.exists()]


def collect_benign(max_rows: int, rng: random.Random):
    files = []
    for d in _candidate_dirs():
        for pattern in ("*.exe", "*.dll"):
            try:
                files.extend(d.glob(pattern))
            except (PermissionError, OSError):
                continue
    print(f"    Candidate PE files found: {len(files):,}", flush=True)
    rng.shuffle(files)

    rows, seen = [], set()
    for p in files:
        if len(rows) >= max_rows:
            break
        try:
            size = p.stat().st_size
            if size < 1024 or size > 8 * 1024 * 1024:
                continue
            data = p.read_bytes()
            vec = exe_features_to_vector(len(data), parse_pe(data))
            key = tuple(vec[c] for c in EXE_ML_FEATURE_COLUMNS)
            if key in seen:
                continue
            seen.add(key)
            vec["label"] = 0
            rows.append(vec)
            if len(rows) % 250 == 0:
                print(f"    ... {len(rows):,} real PE rows", flush=True)
        except Exception:
            continue
    return rows


def _malicious_profile(i: int, rng: random.Random) -> dict:
    a = i % 6
    ch = rng.choices
    if a == 0:  # UPX / Themida packed dropper
        r = dict(file_size=rng.randint(18_000, 950_000), number_of_sections=rng.choice([2, 3, 4]),
                 max_section_entropy=rng.uniform(7.2, 7.99), has_writable_executable_section=ch([1, 0], [80, 20])[0],
                 imported_dll_count=rng.randint(1, 4), imported_function_count=rng.randint(2, 22),
                 suspicious_import_count=rng.randint(2, 7), has_digital_signature=0,
                 overlay_size=ch([0, rng.randint(50_000, 1_800_000)], [45, 55])[0], is_dll=0,
                 has_valid_timestamp=ch([0, 1], [65, 35])[0])
    elif a == 1:  # Process injection / hollowing RAT
        r = dict(file_size=rng.randint(35_000, 1_400_000), number_of_sections=rng.randint(4, 9),
                 max_section_entropy=rng.uniform(6.2, 7.7), has_writable_executable_section=ch([1, 0], [60, 40])[0],
                 imported_dll_count=rng.randint(2, 10), imported_function_count=rng.randint(12, 120),
                 suspicious_import_count=rng.randint(4, 14), has_digital_signature=0,
                 overlay_size=ch([0, rng.randint(10_000, 600_000)], [50, 50])[0], is_dll=ch([0, 1], [85, 15])[0],
                 has_valid_timestamp=ch([0, 1], [50, 50])[0])
    elif a == 2:  # Ransomware
        r = dict(file_size=rng.randint(110_000, 3_500_000), number_of_sections=rng.randint(4, 10),
                 max_section_entropy=rng.uniform(6.8, 7.98), has_writable_executable_section=ch([1, 0], [40, 60])[0],
                 imported_dll_count=rng.randint(3, 14), imported_function_count=rng.randint(25, 180),
                 suspicious_import_count=rng.randint(3, 12), has_digital_signature=0,
                 overlay_size=ch([0, rng.randint(120_000, 2_500_000)], [30, 70])[0], is_dll=0,
                 has_valid_timestamp=ch([0, 1], [40, 60])[0])
    elif a == 3:  # Info-stealer / keylogger
        r = dict(file_size=rng.randint(22_000, 900_000), number_of_sections=rng.randint(3, 7),
                 max_section_entropy=rng.uniform(6.3, 7.85), has_writable_executable_section=ch([1, 0], [45, 55])[0],
                 imported_dll_count=rng.randint(2, 9), imported_function_count=rng.randint(8, 110),
                 suspicious_import_count=rng.randint(3, 11), has_digital_signature=ch([0, 1], [90, 10])[0],
                 overlay_size=ch([0, rng.randint(80_000, 900_000)], [55, 45])[0], is_dll=0,
                 has_valid_timestamp=ch([0, 1], [45, 55])[0])
    elif a == 4:  # Shellcode loader / stager
        r = dict(file_size=rng.randint(8_000, 180_000), number_of_sections=rng.randint(2, 5),
                 max_section_entropy=rng.uniform(6.6, 7.95), has_writable_executable_section=ch([1, 0], [85, 15])[0],
                 imported_dll_count=rng.randint(1, 3), imported_function_count=rng.randint(1, 16),
                 suspicious_import_count=rng.randint(2, 8), has_digital_signature=0,
                 overlay_size=ch([0, rng.randint(20_000, 500_000)], [60, 40])[0], is_dll=0,
                 has_valid_timestamp=ch([0, 1], [70, 30])[0])
    else:  # "Hard" case: DLL sideloader that mimics legitimate software
        r = dict(file_size=rng.randint(60_000, 2_500_000), number_of_sections=rng.randint(4, 7),
                 max_section_entropy=rng.uniform(5.9, 7.1), has_writable_executable_section=ch([1, 0], [25, 75])[0],
                 imported_dll_count=rng.randint(4, 16), imported_function_count=rng.randint(60, 320),
                 suspicious_import_count=rng.randint(2, 7), has_digital_signature=ch([0, 1], [75, 25])[0],
                 overlay_size=ch([0, rng.randint(5_000, 300_000)], [60, 40])[0], is_dll=ch([0, 1], [40, 60])[0],
                 has_valid_timestamp=ch([0, 1], [25, 75])[0])
    r["max_section_entropy"] = round(r["max_section_entropy"], 3)
    r["label"] = 1
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-benign", type=int, default=3000)
    args = ap.parse_args()
    rng = random.Random(42)

    print(f"[1] Scanning real Windows PE files (max {args.max_benign})...")
    benign = collect_benign(args.max_benign, rng)
    print(f"    Real benign PE rows (unique feature vectors): {len(benign):,}")

    print("[2] Generating malware-family PE profiles (6 families)...")
    malicious = [_malicious_profile(i, rng) for i in range(len(benign))]
    print(f"    Malicious profile rows: {len(malicious):,}")

    rows = benign + malicious
    rng.shuffle(rows)
    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=EXE_ML_FEATURE_COLUMNS + ["label"])
        w.writeheader()
        w.writerows(rows)
    print(f"[3] Saved {len(rows):,} rows -> {OUTPUT_CSV}")


if __name__ == "__main__":
    main()
