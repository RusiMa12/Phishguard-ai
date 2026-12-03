"""
ml_url_model.py
----------------
Загружает уже обученную ML-модель (models/url_model.pkl, создаётся
скриптом train_url_model.py) и делает предсказание для одного URL.

Если файл модели не найден (train_url_model.py ещё не запускался),
модуль НЕ падает с ошибкой - приложение просто продолжает работать
в rule-based режиме, как явно требуется в проекте.
"""

from pathlib import Path
import joblib

from url_features import features_to_vector

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "url_model.pkl"

_model_cache = None  # модель загружается один раз и переиспользуется


def _load_model():
    """Загружает models/url_model.pkl в память (один раз за время работы сервера)."""
    global _model_cache
    if _model_cache is not None:
        return _model_cache

    if not MODEL_PATH.exists():
        return None

    try:
        _model_cache = joblib.load(MODEL_PATH)
    except Exception:
        # Файл повреждён или несовместим - работаем без ML, не роняем сервер
        _model_cache = None
    return _model_cache


def is_available() -> bool:
    """Проверяет, обучена ли модель и готова ли она к использованию."""
    return _load_model() is not None


def get_model_metrics() -> dict:
    """Возвращает реальные метрики модели (accuracy/precision/recall/F1), сохранённые
    при обучении. Используется на Dashboard, чтобы НЕ выдумывать точность модели."""
    bundle = _load_model()
    if bundle is None:
        return {}
    return bundle.get("metrics", {})


def _normalize_for_text(url: str) -> str:
    """Тот же формат, что при обучении: нижний регистр, без http(s)://."""
    import re
    return re.sub(r"^https?://", "", str(url).strip(), flags=re.IGNORECASE).lower()


def _predict_matrix(bundle: dict, features_list: list):
    """
    Гибридное предсказание: структурная модель (числовые признаки) +
    текстовая модель (char n-gram TF-IDF), если она есть в файле модели.
    Старые модели без текстовой части продолжают работать как раньше.
    """
    import pandas as pd

    feature_columns = bundle["feature_columns"]
    rows = []
    for feats in features_list:
        vec = features_to_vector(feats)
        rows.append([vec[col] for col in feature_columns])
    # DataFrame с теми же именами колонок, что и при обучении (без warning scikit-learn)
    df = pd.DataFrame(rows, columns=feature_columns)
    p_struct = bundle["model"].predict_proba(df)[:, 1]

    vectorizer = bundle.get("text_vectorizer")
    text_model = bundle.get("text_model")
    if vectorizer is None or text_model is None:
        return p_struct

    texts = [_normalize_for_text(f.get("url", "")) for f in features_list]
    p_text = text_model.predict_proba(vectorizer.transform(texts))[:, 1]
    w = float(bundle.get("blend_text_weight", 0.7))
    return w * p_text + (1 - w) * p_struct


def predict_probability(features: dict):
    """
    Вход:  features - словарь от extract_features() (url_features.py)
    Выход: float 0.0-1.0 - вероятность того, что URL вредоносный,
           либо None, если модель недоступна.
    """
    bundle = _load_model()
    if bundle is None:
        return None
    return float(_predict_matrix(bundle, [features])[0])


def predict_probabilities_batch(features_list: list) -> list:
    """Векторизованное пакетное предсказание для списка признаков URL (например, для Brand Radar)."""
    if not features_list:
        return []
    bundle = _load_model()
    if bundle is None:
        return [None] * len(features_list)
    return [float(p) for p in _predict_matrix(bundle, features_list)]


# Проверка при прямом запуске: python ml_url_model.py
if __name__ == "__main__":
    from url_features import extract_features

    print("Model available:", is_available())
    print("Model metrics:", get_model_metrics())

    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/paypal-login/verify-account?user=test@x",
        "https://secure-bank-login.xn--80ak6aa92e.com/update",
        "https://bit.ly/3xK9zQ2",
    ]
    for u in test_urls:
        p = predict_probability(extract_features(u))
        print(f"{u} -> phishing probability: {p:.4f}" if p is not None else f"{u} -> ML unavailable")
