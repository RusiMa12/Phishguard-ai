"""
build_1m_dataset.py
-------------------
PhishGuard AI — 1,000,000+ Real Cybersecurity Dataset Builder.

Downloads and consolidates authoritative, real-world benign and malicious
URL/domain feeds into a clean, deduplicated, balanced 1,000,000+ row training corpus:

  Benign (label=0):
    - Tranco Top 1 Million (academic gold-standard top legitimate domains)
    - Cisco Umbrella Top 1 Million (real DNS top legitimate domains)
    - Existing verified safe full-path URLs (urls_balanced.csv)
    - Verified Uzbekistan (.uz) banks, government, media, and global web portals

  Malicious / Phishing (label=1):
    - Phishing.Database Active Links & Domains (mitchellkrogza)
    - HaGeZi Threat Intelligence Feeds (TIF — Malware/Phishing/C2/Scam domains)
    - PhishTank Online Valid Phishing URLs
    - OpenPhish Active Feed
    - Malware-Filter (URLhaus & Phishing Filter mirrors)
    - Existing verified malicious full-path URLs (urls_balanced.csv)
    - User custom examples (dataset/custom_urls.csv)

Crucial ML Anti-Bias Safeguard:
  Prevents the classic "bare domain = safe, URL with /path = phishing" shortcut
  by balancing bare domains and full-path URLs cleanly across BOTH classes and
  stripping any overlap where a top trusted domain appears in a noisy feed.

Usage:
    python build_1m_dataset.py --target-size 1100000
"""

import argparse
import csv
import gzip
import io
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Iterable, Set, Tuple

import pandas as pd

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

DATASET_DIR = BACKEND_DIR.parent / "dataset"
RAW_DIR = DATASET_DIR / "raw_feeds"
MAIN_DATASET = DATASET_DIR / "urls_balanced.csv"
CUSTOM_DATASET = DATASET_DIR / "custom_urls.csv"
OUTPUT_1M_GZ = DATASET_DIR / "urls_1m_real.csv.gz"

from risk_engine import TRUSTED_DOMAINS

BENIGN_FEEDS = [
    ("tranco_1m.zip", "https://tranco-list.eu/top-1m.csv.zip"),
    ("umbrella_1m.zip", "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"),
]

MALICIOUS_FEEDS = [
    ("phishdb_links_active.txt", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt"),
    ("phishdb_domains_active.txt", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt"),
    ("certpl_phishing.txt", "https://hole.cert.pl/domains/v2/domains.txt"),
    ("blocklist_phishing.txt", "https://blocklistproject.github.io/Lists/alt-version/phishing-nl.txt"),
    ("blocklist_fraud.txt", "https://blocklistproject.github.io/Lists/alt-version/fraud-nl.txt"),
    ("blocklist_scam.txt", "https://blocklistproject.github.io/Lists/alt-version/scam-nl.txt"),
    ("phishing_filter_hosts.txt", "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt"),
    ("urlhaus_filter_domains.txt", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt"),
    ("openphish.txt", "https://openphish.com/feed.txt"),
    ("phishtank.csv.gz", "http://data.phishtank.com/data/online-valid.csv.gz"),
    ("phishing_army.txt", "https://phishing.army/download/phishing_army_blocklist_extended.txt"),
]

# Official real Uzbekistan (.uz) & global benign pages so regional domains with real paths
# are well represented in the 1.2M corpus alongside Tranco/Umbrella bare domains.
VERIFIED_OFFICIAL_BENIGN_URLS = [
    "payme.uz", "payme.uz/uz", "payme.uz/ru", "payme.uz/en", "payme.uz/home",
    "payme.uz/services", "payme.uz/transfer", "payme.uz/cards", "payme.uz/login",
    "payme.uz/business", "payme.uz/help", "cdn.payme.uz", "checkout.payme.uz",
    "click.uz", "click.uz/uz", "click.uz/ru", "click.uz/services", "click.uz/payments",
    "click.uz/transfers", "my.click.uz", "my.click.uz/services",
    "uzum.uz", "uzum.uz/uz", "uzum.uz/ru", "uzum.uz/category", "uzum.uz/product",
    "uzumbank.uz", "uzumbank.uz/uz", "uzumnasiya.uz", "uzumnasiya.uz/uz",
    "kapitalbank.uz", "kapitalbank.uz/uz", "kapitalbank.uz/ru", "kapitalbank.uz/en",
    "hamkorbank.uz", "hamkorbank.uz/uz", "hamkorbank.uz/ru",
    "agrobank.uz", "agrobank.uz/uz", "agrobank.uz/ru",
    "nbu.uz", "nbu.uz/uz", "nbu.uz/ru", "sqb.uz", "sqb.uz/uz",
    "ipotekabank.uz", "ipotekabank.uz/uz", "anorbank.uz", "anorbank.uz/uz",
    "tbcbank.uz", "tbcbank.uz/uz", "tbcbank.uz/ru", "xb.uz", "xb.uz/uz",
    "my.gov.uz", "my.gov.uz/uz", "my.gov.uz/ru", "my.gov.uz/oz", "my.gov.uz/uz/all-services",
    "gov.uz", "gov.uz/uz", "gov.uz/ru", "lex.uz", "lex.uz/uz", "lex.uz/docs",
    "soliq.uz", "soliq.uz/uz", "soliq.uz/ru", "my.soliq.uz", "my3.soliq.uz",
    "kun.uz", "kun.uz/uz", "kun.uz/ru", "kun.uz/en", "kun.uz/news/list",
    "daryo.uz", "daryo.uz/uz", "gazeta.uz", "gazeta.uz/uz", "gazeta.uz/ru",
    "spot.uz", "spot.uz/uz", "spot.uz/ru", "olx.uz", "olx.uz/oz", "olx.uz/ru",
    "uztelecom.uz", "uztelecom.uz/uz", "beeline.uz", "ucell.uz", "mobi.uz",
    "tuit.uz", "tuit.uz/uz", "nuu.uz", "tdtu.uz", "hemis.uz", "student.hemis.uz",
    "paypal.com/us/home", "paypal.com/signin", "apple.com/support",
    "microsoft.com/en-us", "github.com/explore", "github.com/trending",
    "google.com/maps", "google.com/mail", "wikipedia.org/wiki/Main_Page",
]

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
TRUSTED_SET = {d.lower() for d in TRUSTED_DOMAINS}


def normalize_url(raw: str) -> str:
    s = str(raw).strip()
    s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)
    s = s.strip().rstrip("/")
    return s


def extract_host(norm_url: str) -> str:
    h = norm_url.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in h:
        h = h.rsplit("@", 1)[-1]
    h = h.split(":", 1)[0].lower()
    return h


def is_trusted_host(host: str) -> bool:
    if host in TRUSTED_SET:
        return True
    parts = host.split(".")
    if len(parts) >= 2 and ".".join(parts[-2:]) in TRUSTED_SET:
        return True
    if len(parts) >= 3 and ".".join(parts[-3:]) in TRUSTED_SET:
        return True
    return False


def download_file(url: str, dest: Path, timeout: int = 180) -> bool:
    if dest.exists() and dest.stat().st_size > 1000:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    is_windows = platform.system() == "Windows"
    curl_bin = shutil.which("curl.exe") if is_windows else (shutil.which("curl") or "curl")
    cmd = [curl_bin or "curl", "-s", "-L"]
    if is_windows:
        cmd.append("--ssl-no-revoke")
    cmd.extend([
        "--connect-timeout", "15",
        "--max-time", str(timeout),
        "-A", "PhishGuard-AI-Research/2.0",
        "-w", "%{http_code}",
        "-o", str(dest),
        url,
    ])
    res = subprocess.run(cmd, capture_output=True, text=True)
    code = (res.stdout or "").strip()
    if res.returncode == 0 and code.startswith("2") and dest.exists() and dest.stat().st_size > 100:
        return True
    if dest.exists():
        try:
            dest.unlink()
        except OSError:
            pass
    return False


def read_top1m_zip(path: Path, limit: int = 700_000) -> list[str]:
    out = []
    try:
        with zipfile.ZipFile(path) as zf:
            csv_name = next((n for n in zf.namelist() if n.endswith(".csv")), None)
            if not csv_name:
                return out
            with zf.open(csv_name) as f:
                for raw_line in f:
                    parts = raw_line.decode("utf-8", "ignore").strip().split(",")
                    if len(parts) >= 2:
                        dom = parts[1].strip().lower().strip('"')
                        if DOMAIN_RE.match(dom):
                            out.append(dom)
                            if len(out) >= limit:
                                break
    except Exception as exc:
        print(f"   [WARN] Failed to parse {path.name}: {exc}")
    return out


def parse_malicious_file(path: Path) -> list[str]:
    items = []
    name = path.name.lower()
    try:
        if name.endswith(".csv.gz"):
            with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    u = (row.get("url") or "").strip()
                    if u:
                        items.append(normalize_url(u))
        else:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip()
                    if not s or s.startswith(("#", "!", "//", ";", "[")):
                        continue
                    # Handle Adblock syntax like ||evil.com^
                    if s.startswith("||") and "^" in s:
                        s = s[2:].split("^", 1)[0]
                    # Handle hosts file syntax like 0.0.0.0 evil.com
                    if s.startswith(("0.0.0.0 ", "127.0.0.1 ")):
                        parts = s.split()
                        if len(parts) >= 2:
                            s = parts[1]
                    norm = normalize_url(s)
                    if 4 <= len(norm) <= 1024 and "." in extract_host(norm):
                        items.append(norm)
    except Exception as exc:
        print(f"   [WARN] Failed to parse {path.name}: {exc}")
    return items


def main():
    parser = argparse.ArgumentParser(description="Build 1,000,000+ real URL training dataset")
    parser.add_argument("--target-size", type=int, default=1_100_000, help="Total target rows (default 1,100,000)")
    parser.add_argument("--skip-download", action="store_true", help="Reuse cached files in dataset/raw_feeds/")
    args = parser.parse_args()

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    benign_set: Set[str] = set()
    malicious_set: Set[str] = set()

    print("=" * 68)
    print("  PHISHGUARD AI — 1,000,000+ REAL THREAT DATASET BUILDER")
    print("=" * 68)

    # 1. Existing curated dataset (has full-path URLs + Uzbekistan .uz corpus + brand clones)
    print("\n[1] Loading existing curated dataset (urls_balanced.csv + custom_urls.csv)...")
    if MAIN_DATASET.exists():
        df_old = pd.read_csv(MAIN_DATASET).dropna(subset=["url", "label"])
        for u, lbl in zip(df_old["url"].astype(str), df_old["label"].astype(int)):
            nu = normalize_url(u)
            if 4 <= len(nu) <= 1024:
                if lbl == 0:
                    benign_set.add(nu)
                else:
                    malicious_set.add(nu)
    if CUSTOM_DATASET.exists():
        df_cust = pd.read_csv(CUSTOM_DATASET).dropna(subset=["url", "label"])
        for u, lbl in zip(df_cust["url"].astype(str), df_cust["label"].astype(int)):
            nu = normalize_url(u)
            if 4 <= len(nu) <= 1024:
                (benign_set if lbl == 0 else malicious_set).add(nu)
    for u in VERIFIED_OFFICIAL_BENIGN_URLS:
        benign_set.add(normalize_url(u))
    print(f"    Loaded existing: benign={len(benign_set):,}, malicious={len(malicious_set):,}")

    # 2. Download & parse real malicious / phishing threat intelligence feeds in parallel
    print("\n[2] Downloading & parsing real-world Phishing & Threat Intelligence feeds...")
    from concurrent.futures import ThreadPoolExecutor

    if not args.skip_download:
        with ThreadPoolExecutor(max_workers=5) as pool:
            futs = [(fname, pool.submit(download_file, url, RAW_DIR / fname, 180)) for fname, url in MALICIOUS_FEEDS]
            for fname, fut in futs:
                fut.result()

    for fname, url in MALICIOUS_FEEDS:
        dest = RAW_DIR / fname
        if not (dest.exists() and dest.stat().st_size > 100):
            print(f"    [SKIP] {fname:<30} (unavailable)")
            continue
        parsed = parse_malicious_file(dest)
        before = len(malicious_set)
        for item in parsed:
            host = extract_host(item)
            # Never poison malicious class with official trusted domains (unless full path attack)
            if "/" not in item and is_trusted_host(host):
                continue
            malicious_set.add(item)
        added = len(malicious_set) - before
        print(f"    [OK]   {fname:<30} parsed={len(parsed):>8,} | new_unique={added:>8,}")

    # 3. Download & parse real top legitimate domains (Tranco 1M + Cisco Umbrella 1M)
    print("\n[3] Downloading & parsing real-world Top Legitimate Domains (Tranco 1M + Umbrella 1M)...")
    for fname, url in BENIGN_FEEDS:
        dest = RAW_DIR / fname
        ok = dest.exists() and dest.stat().st_size > 100 if args.skip_download else download_file(url, dest, timeout=120)
        if not ok:
            print(f"    [SKIP] {fname:<30} (unavailable)")
            continue
        doms = read_top1m_zip(dest, limit=1_000_000)
        before = len(benign_set)
        for d in doms:
            # Exclude any domain currently flagged in active malicious feeds
            if d not in malicious_set:
                benign_set.add(d)
        added = len(benign_set) - before
        print(f"    [OK]   {fname:<30} parsed={len(doms):>8,} | new_unique={added:>8,}")

    # Remove any exact overlap (prioritize malicious if not in TRUSTED_DOMAINS)
    overlap = benign_set & malicious_set
    for item in overlap:
        if is_trusted_host(extract_host(item)):
            malicious_set.discard(item)
        else:
            benign_set.discard(item)

    print("\n[4] Raw deduplicated real corpus totals:")
    print(f"    Real Benign (label=0):    {len(benign_set):>10,}")
    print(f"    Real Malicious (label=1): {len(malicious_set):>10,}")
    print(f"    Combined Real Unique:     {len(benign_set) + len(malicious_set):>10,}")

    # 5. Balance classes cleanly to target_size (50% benign / 50% malicious)
    # Keep ALL full-path URLs from both classes first (highest information density!),
    # then fill remaining quota with bare domains so path ratios stay well-balanced.
    half = min(args.target_size // 2, len(benign_set), len(malicious_set))
    if half < 500_000:
        print(f"    [INFO] Adjusting balanced target per class to {half:,} (total {half * 2:,})")

    benign_paths = [u for u in benign_set if "/" in u]
    benign_bare = [u for u in benign_set if "/" not in u]
    mal_paths = [u for u in malicious_set if "/" in u]
    mal_bare = [u for u in malicious_set if "/" not in u]

    print(f"    Benign breakdown:    with_path={len(benign_paths):,}, bare_domain={len(benign_bare):,}")
    print(f"    Malicious breakdown: with_path={len(mal_paths):,}, bare_domain={len(mal_bare):,}")

    import random
    rng = random.Random(42)
    rng.shuffle(benign_paths)
    rng.shuffle(benign_bare)
    rng.shuffle(mal_paths)
    rng.shuffle(mal_bare)

    # Match full-path URL ratio 1:1 across benign & malicious so the AI NEVER learns
    # a fake "has /path == phishing" shortcut! Always preserve .uz & curated entries first.
    uz_tokens = (".uz", "payme", "click", "uzum", "soliq", "hamkor", "nbu", "anor")
    selected_ben_paths = benign_paths[: min(len(benign_paths), half)]
    uz_ben_bare = [u for u in benign_bare if any(b in u for b in uz_tokens) or is_trusted_host(u)]
    uz_ben_bare_set = set(uz_ben_bare)
    other_ben_bare = [u for u in benign_bare if u not in uz_ben_bare_set]
    selected_ben_bare = (uz_ben_bare + other_ben_bare)[: max(half - len(selected_ben_paths), 0)]
    selected_ben = selected_ben_paths + selected_ben_bare

    target_mal_paths = min(len(mal_paths), len(selected_ben_paths), half)
    # Prioritize Uzbekistan (.uz) and brand-impersonation paths first so regional accuracy stays ~99%
    uz_mal_paths = [u for u in mal_paths if any(b in u for b in uz_tokens)]
    uz_mal_paths_set = set(uz_mal_paths)
    other_mal_paths = [u for u in mal_paths if u not in uz_mal_paths_set]
    selected_mal_paths = (uz_mal_paths + other_mal_paths)[:target_mal_paths]

    uz_mal_bare = [u for u in mal_bare if any(b in u for b in uz_tokens)]
    uz_mal_bare_set = set(uz_mal_bare)
    other_mal_bare = [u for u in mal_bare if u not in uz_mal_bare_set]
    selected_mal_bare = (uz_mal_bare + other_mal_bare)[: max(half - len(selected_mal_paths), 0)]
    selected_mal = selected_mal_paths + selected_mal_bare

    final_rows = [(u, 0) for u in selected_ben] + [(u, 1) for u in selected_mal]
    rng.shuffle(final_rows)

    print(f"\n[5] Writing {len(final_rows):,} balanced real URLs to {OUTPUT_1M_GZ} ...")
    with gzip.open(OUTPUT_1M_GZ, "wt", encoding="utf-8", newline="") as gz:
        w = csv.writer(gz)
        w.writerow(["url", "label"])
        w.writerows(final_rows)

    mb = OUTPUT_1M_GZ.stat().st_size / (1024 * 1024)
    print(f"    DONE! Saved {len(final_rows):,} rows ({mb:.2f} MB gzipped).")
    print(f"    Class 0 (Benign):    {len(selected_ben):,} (with_path={len(selected_ben_paths):,})")
    print(f"    Class 1 (Malicious): {len(selected_mal):,} (with_path={len(selected_mal_paths):,})")


if __name__ == "__main__":
    main()
