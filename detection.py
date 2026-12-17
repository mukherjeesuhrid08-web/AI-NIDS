"""detection.py - runs the model on a flow, saves results, and creates alerts."""
from datetime import datetime
import numpy as np
import database
import model
from ml.preprocess import make_demo_row

PROTOCOL_BY_PORT = {80: "HTTP", 443: "HTTP", 8080: "HTTP", 53: "UDP"}


def severity_from_risk(risk):
    if risk >= 80:
        return "High"
    if risk >= 50:
        return "Medium"
    return "Low"


def analyze_flow(flow, src_ip, dst_ip, protocol, timestamp=None, data_source="form"):
    """Predict -> save traffic -> save result -> create alert if suspicious."""
    category, risk = model.predict(flow)
    label = "Normal" if category == "BENIGN" else "Suspicious"
    ts = timestamp or datetime.now().isoformat(timespec="seconds")
    size = int(flow["Total Length of Fwd Packets"] + flow["Total Length of Bwd Packets"])

    traffic_id = database.execute(
        "INSERT INTO Network_Traffic (src_ip, dst_ip, protocol, dst_port, packet_size, timestamp, status, data_source)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (src_ip, dst_ip, protocol, int(flow["Destination Port"]), size, ts, label, data_source))
    database.execute(
        "INSERT INTO Detection_Results (traffic_id, predicted_label, category, risk_score, created_at)"
        " VALUES (?,?,?,?,?)", (traffic_id, label, category, risk, ts))
    severity = None
    if label == "Suspicious":
        severity = severity_from_risk(risk)
        database.execute(
            "INSERT INTO Security_Alerts (traffic_id, src_ip, attack_type, severity, risk_score, detected_at)"
            " VALUES (?,?,?,?,?,?)", (traffic_id, src_ip, category, severity, risk, ts))
    return {"label": label, "category": category, "risk_score": risk, "severity": severity}


def random_ip(rng, internal=False):
    if internal:
        return f"192.168.1.{rng.integers(2, 250)}"
    return f"{rng.choice([45, 91, 103, 185, 203])}.{rng.integers(1, 255)}.{rng.integers(1, 255)}.{rng.integers(1, 255)}"


def replay_sample_flows(count, data_source="replay", spread_hours=0):
    """Generate sample flows, run them through the REAL model, and store the results.
    The flows are synthetic samples, NOT live network traffic."""
    rng = np.random.default_rng()
    kinds = rng.choice(["BENIGN", "DoS", "PortScan", "BruteForce"], size=count, p=[0.75, 0.08, 0.09, 0.08])
    now = datetime.now()
    for k in kinds:
        flow = make_demo_row(k, rng)
        port = flow["Destination Port"]
        protocol = PROTOCOL_BY_PORT.get(port, "TCP")
        if spread_hours:
            ts = datetime.fromtimestamp(now.timestamp() - rng.integers(0, spread_hours * 3600))
        else:
            ts = now
        attacker = k != "BENIGN"
        analyze_flow(flow, random_ip(rng, internal=not attacker), random_ip(rng, internal=attacker),
                     protocol, ts.isoformat(timespec="seconds"), data_source)
