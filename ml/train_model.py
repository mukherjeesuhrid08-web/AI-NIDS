"""train_model.py - trains the Random Forest and saves model + REAL metrics.

Run from the project root:   python ml/train_model.py
- If CSV files exist in dataset/ (CIC-IDS2017) they are used.
- Otherwise a synthetic DEMO dataset is generated and the metrics are labelled as demo.
"""
import json
import os
import sys
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix
from sklearn.model_selection import train_test_split

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from preprocess import FEATURES, LABEL, load_real_dataset, make_demo_dataset

ML_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(ML_DIR, "intrusion_model.pkl")
METRICS_PATH = os.path.join(ML_DIR, "metrics.json")


def main():
    df = load_real_dataset(os.path.join(ML_DIR, "..", "dataset"))
    if df is None:
        print("No CSV in dataset/ -> using synthetic DEMO data.")
        df, dataset_name = make_demo_dataset(), "Synthetic demo data (NOT real traffic)"
    else:
        dataset_name = "CIC-IDS2017 (sampled)"
    print("Rows:", len(df), "\n", df[LABEL].value_counts())

    X, y = df[FEATURES], df[LABEL]
    # Split FIRST, stratified so rare attack types appear in both sets.
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y)

    model = RandomForestClassifier(n_estimators=100, class_weight="balanced",
                                   random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)
    pred = model.predict(X_test)

    labels = sorted(y.unique())
    p, r, f1, _ = precision_recall_fscore_support(y_test, pred, average="weighted", zero_division=0)
    metrics = {
        "dataset": dataset_name,
        "train_rows": len(X_train), "test_rows": len(X_test),
        "accuracy": round(accuracy_score(y_test, pred), 4),
        "precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4),
        "labels": labels,
        "confusion_matrix": confusion_matrix(y_test, pred, labels=labels).tolist(),
    }
    joblib.dump({"model": model, "features": FEATURES}, MODEL_PATH)
    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)
    print("Saved model and metrics:", {k: metrics[k] for k in ("accuracy", "precision", "recall", "f1")})


if __name__ == "__main__":
    main()
