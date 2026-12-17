"""model.py - loads the trained model and metrics, and makes predictions."""
import json
import os
import joblib
import pandas as pd

ML_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ml")
MODEL_PATH = os.path.join(ML_DIR, "intrusion_model.pkl")
METRICS_PATH = os.path.join(ML_DIR, "metrics.json")

_bundle = None


def is_trained():
    return os.path.exists(MODEL_PATH)


def _load():
    global _bundle
    if _bundle is None:
        _bundle = joblib.load(MODEL_PATH)
    return _bundle


def get_features():
    return _load()["features"]


def get_metrics():
    if not os.path.exists(METRICS_PATH):
        return None
    with open(METRICS_PATH) as f:
        return json.load(f)


def predict(row):
    """row = dict of feature values. Returns (category, risk_score 0-100)."""
    bundle = _load()
    X = pd.DataFrame([row])[bundle["features"]]
    model = bundle["model"]
    probs = model.predict_proba(X)[0]
    classes = list(model.classes_)
    category = classes[probs.argmax()]
    benign_prob = probs[classes.index("BENIGN")] if "BENIGN" in classes else 0
    risk = round((1 - benign_prob) * 100, 1)
    return category, risk
