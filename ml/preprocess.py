"""preprocess.py - feature list, dataset cleaning, and a synthetic DEMO dataset generator.

The feature names match CIC-IDS2017 column names, so real CIC-IDS2017 CSV files
can be dropped into the dataset/ folder and used without code changes.
"""
import glob
import numpy as np
import pandas as pd

FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Flow Bytes/s",
    "Flow Packets/s", "Fwd Packet Length Mean", "Bwd Packet Length Mean",
    "SYN Flag Count", "ACK Flag Count",
]
LABEL = "Label"

# CIC-IDS2017 has many labels; we group them into a few simple categories.
def simplify_label(label):
    l = str(label).strip().lower()
    if l == "benign":
        return "BENIGN"
    if "dos" in l or "ddos" in l or "heartbleed" in l:
        return "DoS"
    if "portscan" in l:
        return "PortScan"
    if "patator" in l or "brute" in l:
        return "BruteForce"
    return "Other Attack"


def clean(df):
    """Fix column names, drop bad values, remove duplicate rows."""
    df.columns = df.columns.str.strip()
    df = df[FEATURES + [LABEL]].copy()
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    df = df.drop_duplicates()
    df[LABEL] = df[LABEL].apply(simplify_label)
    return df


def load_real_dataset(folder="dataset", rows_per_file=40000):
    """Load CIC-IDS2017 CSVs (if the user added them) using a manageable sample."""
    files = glob.glob(f"{folder}/*.csv")
    if not files:
        return None
    parts = []
    for f in files:
        df = pd.read_csv(f, skipinitialspace=True)
        if len(df) > rows_per_file:
            df = df.sample(rows_per_file, random_state=42)
        parts.append(df)
    return clean(pd.concat(parts, ignore_index=True))


def make_demo_row(kind, rng):
    """One synthetic flow. These are INVENTED patterns, not real traffic."""
    if kind == "BENIGN":
        port = rng.choice([80, 443, 53, 8080, 22])
        fwd, bwd = rng.integers(2, 30), rng.integers(2, 30)
        dur = rng.integers(10_000, 5_000_000)
        fl, bl = fwd * rng.integers(40, 600), bwd * rng.integers(40, 1200)
        syn, ack = rng.integers(0, 2), rng.integers(1, 3)
    elif kind == "DoS":
        port = rng.choice([80, 443])
        fwd, bwd = rng.integers(200, 3000), rng.integers(0, 5)
        dur = rng.integers(1_000, 300_000)
        fl, bl = fwd * rng.integers(0, 60), bwd * rng.integers(0, 60)
        syn, ack = rng.integers(1, 3), rng.integers(0, 2)
    elif kind == "PortScan":
        port = rng.integers(1, 65535)
        fwd, bwd = 1, rng.integers(0, 2)
        dur = rng.integers(1, 5_000)
        fl, bl = rng.integers(0, 60), rng.integers(0, 60)
        syn, ack = 1, 0
    else:  # BruteForce
        port = rng.choice([21, 22, 3389])
        fwd, bwd = rng.integers(8, 40), rng.integers(8, 40)
        dur = rng.integers(500_000, 3_000_000)
        fl, bl = fwd * rng.integers(20, 90), bwd * rng.integers(20, 90)
        syn, ack = rng.integers(1, 3), rng.integers(5, 15)
    secs = max(dur / 1e6, 1e-6)
    return {
        "Destination Port": int(port), "Flow Duration": int(dur),
        "Total Fwd Packets": int(fwd), "Total Backward Packets": int(bwd),
        "Total Length of Fwd Packets": int(fl), "Total Length of Bwd Packets": int(bl),
        "Flow Bytes/s": (fl + bl) / secs, "Flow Packets/s": (fwd + bwd) / secs,
        "Fwd Packet Length Mean": fl / max(fwd, 1), "Bwd Packet Length Mean": bl / max(bwd, 1),
        "SYN Flag Count": int(syn), "ACK Flag Count": int(ack),
    }


def make_demo_dataset(n=6000, seed=42):
    rng = np.random.default_rng(seed)
    kinds = rng.choice(["BENIGN", "DoS", "PortScan", "BruteForce"], size=n, p=[0.7, 0.1, 0.1, 0.1])
    rows = [dict(make_demo_row(k, rng), **{LABEL: k}) for k in kinds]
    return pd.DataFrame(rows)
