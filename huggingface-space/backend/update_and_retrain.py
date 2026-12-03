"""
update_and_retrain.py
---------------------
Одна команда для "прокачки" ИИ: собирает новые обучающие данные и переобучает модель.

Что делает:
  1) Берёт текущий dataset/urls_balanced.csv.
  2) Подтягивает СВЕЖИЕ живые фишинговые ссылки из открытых фидов (OpenPhish,
     Phishing.Database) - label=1. Если сеть недоступна, шаг просто пропускается.
  3) Читает ВАШИ собственные примеры из dataset/custom_urls.csv (колонки url,label)
     - сюда можно в любой момент добавить ссылки, на которых ИИ ошибся.
  4) Добавляет узбекские реальные сайты (банки, госпорталы, СМИ, маркетплейсы) как
     label=0 и сгенерированные клоны этих брендов (омоглифы, суффиксы, опасные TLD)
     как label=1 - модель почти не видела зону .uz.
  5) Приводит все ссылки к одному формату (без http:// / https://), убирает дубли.
     Именно перекос схемы в старом датасете заставлял модель считать https подозрительным.
  6) Сохраняет датасет и запускает train_url_model.py.

Запуск:
    python update_and_retrain.py            # собрать данные + переобучить
    python update_and_retrain.py --no-train # только обновить датасет
    python update_and_retrain.py --no-net   # без скачивания из интернета
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

import pandas as pd
import requests

BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

# Windows-консоль по умолчанию cp1252 - принудительно UTF-8, чтобы не падать на кириллице
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

DATASET_DIR = BACKEND_DIR.parent / "dataset"
MAIN_DATASET = DATASET_DIR / "urls_balanced.csv"
CUSTOM_DATASET = DATASET_DIR / "custom_urls.csv"

FEEDS = {
    "OpenPhish": "https://openphish.com/feed.txt",
    "Phishing.Database (active)": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE-today.txt",
    "Phishing.Database (new)": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-NEW-today.txt",
}
MAX_PER_FEED = 20000

# Реальные легитимные узбекские и популярные сайты (label=0), с типичными путями
LEGIT_UZ_DOMAINS = [
    "payme.uz", "click.uz", "uzum.uz", "hamkorbank.uz", "kapitalbank.uz", "agrobank.uz",
    "sqb.uz", "nbu.uz", "ipotekabank.uz", "xalqbanki.uz", "anorbank.uz", "tbcbank.uz",
    "ipakyulibank.uz", "infinbank.uz", "aloqabank.uz", "asakabank.uz", "mkbank.uz",
    "soliq.uz", "my.gov.uz", "gov.uz", "lex.uz", "cbu.uz", "president.uz", "mfa.uz",
    "kun.uz", "gazeta.uz", "daryo.uz", "uza.uz", "podrobno.uz", "sport.uz", "championat.asia",
    "olx.uz", "uzex.uz", "asaxiy.uz", "mediapark.uz", "texnomart.uz", "idea.uz",
    "tuit.uz", "nuu.uz", "wiut.uz", "inha.uz", "ziyonet.uz", "edu.uz", "hemis.uz",
    "uzbekistan.travel", "railway.uz", "uzairways.com", "beeline.uz", "ucell.uz", "mobi.uz",
    "uztelecom.uz", "tasix.uz", "uzpost.uz", "yandex.uz", "taxi.yandex.uz", "express24.uz",
    "hh.uz", "ish.uz", "imv.uz", "realt24.uz", "avtoelon.uz", "uybor.uz",
]
LEGIT_PATHS = ["", "/", "/uz", "/ru", "/en", "/login", "/auth/login", "/about", "/contacts",
               "/news", "/payments", "/personal/cabinet", "/help", "/faq", "/services"]

LEGIT_GLOBAL = [
    "google.com", "youtube.com", "facebook.com", "wikipedia.org", "instagram.com", "github.com",
    "microsoft.com", "apple.com", "amazon.com", "paypal.com", "telegram.org", "web.telegram.org",
    "whatsapp.com", "linkedin.com", "stackoverflow.com", "cloudflare.com", "mozilla.org",
    "login.microsoftonline.com", "accounts.google.com", "secure.paypal.com", "appleid.apple.com",
    "account.microsoft.com", "mail.google.com", "drive.google.com", "docs.google.com",
]
LEGIT_GLOBAL_PATHS = ["", "/", "/login", "/signin", "/account", "/security", "/settings", "/help/verify"]

PHISH_WORDS = ["login", "verify", "secure", "account", "update", "confirm", "bonus", "tolov", "kredit", "cabinet"]
PHISH_TLDS = [".click", ".top", ".site", ".xyz", ".cc", ".tk", ".ml", ".cfd", ".live", ".link", ".buzz", ".online", ".shop"]


def normalize(url: str) -> str:
    u = str(url).strip()
    u = re.sub(r"^https?://", "", u, flags=re.IGNORECASE)
    u = u.rstrip()
    return u


def _http_get_text(link: str) -> str:
    """requests -> при SSL-ошибке (частая проблема хранилища сертификатов Python на Windows)
    запасной путь через системный curl, который проверяет сертификаты через Windows."""
    try:
        resp = requests.get(link, timeout=25)
        if resp.status_code == 200:
            return resp.text
        raise RuntimeError(f"HTTP {resp.status_code}")
    except requests.exceptions.SSLError:
        out = subprocess.run(
            ["curl", "-s", "-L", "--max-time", "40", "--ssl-no-revoke", link],
            capture_output=True, timeout=60,
        )
        if out.returncode != 0 or not out.stdout:
            raise RuntimeError("curl fallback failed")
        return out.stdout.decode("utf-8", "ignore")


def fetch_feeds() -> pd.DataFrame:
    rows = []
    for name, link in FEEDS.items():
        try:
            text = _http_get_text(link)
            urls = [l.strip() for l in text.splitlines() if l.strip().lower().startswith("http")]
            urls = urls[:MAX_PER_FEED]
            print(f"   [{name}] получено {len(urls)} живых фишинговых ссылок")
            rows += [(normalize(u), 1) for u in urls]
        except Exception as exc:
            print(f"   [{name}] недоступно ({exc.__class__.__name__}: {exc}) - пропущено")
    return pd.DataFrame(rows, columns=["url", "label"])


def build_legit_uz() -> pd.DataFrame:
    rows = []
    for d in LEGIT_UZ_DOMAINS:
        for p in LEGIT_PATHS:
            rows.append((f"{d}{p}", 0))
            rows.append((f"www.{d}{p}", 0))
    for d in LEGIT_GLOBAL:
        for p in LEGIT_GLOBAL_PATHS:
            rows.append((f"{d}{p}", 0))
    return pd.DataFrame(rows, columns=["url", "label"])


def build_synthetic_uz_phishing() -> pd.DataFrame:
    """Клоны узбекских брендов: омоглифы, суффиксы, опасные TLD, поддомены-обманки."""
    from services.brand_radar import UZBEK_BRAND_PRESETS, generate_brand_mutations

    rows = []
    for brand in UZBEK_BRAND_PRESETS:
        core = brand["official_domain"].split(".")[0]
        for m in generate_brand_mutations(brand["name"], brand["official_domain"]):
            dom = m["punycode"] or m["clone_domain"]
            for p in ["", "/", "/login", "/auth/verify", "/bonus", "/tolov?card=1"]:
                rows.append((f"{dom}{p}", 1))
        for tld in PHISH_TLDS:
            for w in PHISH_WORDS[:6]:
                rows.append((f"{core}-{w}{tld}/auth?id=1", 1))
                rows.append((f"{w}-{core}{tld}", 1))
        # поддомен-обманка: brand.uz.evil-host.xyz
        for tld in PHISH_TLDS[:6]:
            rows.append((f"{core}.uz.secure-pay{tld}/login", 1))
            rows.append((f"www.{core}.uz-verify{tld}/", 1))
        # IP-адрес + бренд в пути
        rows.append((f"185.234.12.77/{core}/login", 1))
        rows.append((f"91.203.5.14/{core}-uz/verify", 1))
    return pd.DataFrame(rows, columns=["url", "label"])


def load_custom() -> pd.DataFrame:
    if not CUSTOM_DATASET.exists():
        CUSTOM_DATASET.write_text("url,label\n", encoding="utf-8")
        print(f"   Создан шаблон {CUSTOM_DATASET.name} (добавляйте сюда свои ссылки: url,label)")
        return pd.DataFrame(columns=["url", "label"])
    df = pd.read_csv(CUSTOM_DATASET).dropna(subset=["url", "label"])
    df["url"] = df["url"].map(normalize)
    df["label"] = df["label"].astype(int)
    print(f"   Ваши собственные примеры: {len(df)}")
    return df[["url", "label"]]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-train", action="store_true", help="Только обновить датасет")
    parser.add_argument("--no-net", action="store_true", help="Не скачивать фиды из интернета")
    args = parser.parse_args()

    print("1) Загрузка текущего датасета...")
    base = pd.read_csv(MAIN_DATASET).dropna(subset=["url", "label"])
    base["url"] = base["url"].map(normalize)
    base["label"] = base["label"].astype(int)
    print(f"   Было строк: {len(base)}")

    parts = [base]

    print("2) Свежие живые угрозы из открытых фидов...")
    if args.no_net:
        print("   (--no-net) пропущено")
    else:
        parts.append(fetch_feeds())

    print("3) Ваши собственные примеры (dataset/custom_urls.csv)...")
    parts.append(load_custom())

    print("4) Узбекские сайты (label=0) и клоны брендов (label=1)...")
    legit = build_legit_uz()
    synth = build_synthetic_uz_phishing()
    print(f"   Легитимных .uz/мировых: {len(legit)}, синтетических фишинг-клонов: {len(synth)}")
    parts += [legit, synth]

    df = pd.concat(parts, ignore_index=True)
    df = df[df["url"].str.len().between(4, 2000)]
    df = df.drop_duplicates(subset=["url"], keep="last").reset_index(drop=True)

    print("5) Итоговый датасет:")
    print(f"   Всего: {len(df)} | безопасных (0): {(df.label == 0).sum()} | фишинг (1): {(df.label == 1).sum()}")
    df.to_csv(MAIN_DATASET, index=False)
    print(f"   Сохранён: {MAIN_DATASET}")

    if args.no_train:
        print("\nГотово (обучение пропущено: --no-train).")
        return

    print("\n6) Переобучение модели (займёт несколько минут)...")
    subprocess.run(
        [sys.executable, "-X", "utf8", str(BACKEND_DIR / "train_url_model.py")],
        cwd=str(BACKEND_DIR), check=True,
        env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"},
    )
    print("\nГОТОВО! ИИ переобучен. Перезапустите сервер, чтобы он подхватил новую модель.")


if __name__ == "__main__":
    main()
