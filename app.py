"""app.py - the Flask application: page routes and JSON API routes."""
import csv
import io
import json
import os
import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, jsonify, Response

import auth
import database
import detection
import model
import website_scanner

app = Flask(__name__)
# On a real server set SECRET_KEY as an environment variable.
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")
database.init_db()


# ---------- Login / setup ----------
@app.route("/setup", methods=["GET", "POST"])
def setup():
    if not auth.no_users_yet():              # only allowed while there are no users
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 8:
            error = "Username needs 3+ characters and password needs 8+ characters."
        else:
            auth.create_user(username, password)
            return redirect(url_for("login"))
    return render_template("login.html", setup=True, error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if auth.no_users_yet():
        return redirect(url_for("setup"))
    error = None
    if request.method == "POST":
        user = auth.verify_user(request.form.get("username", "").strip(), request.form.get("password", ""))
        if user:
            session["user"] = user["username"]
            return redirect(url_for("dashboard"))
        error = "Wrong username or password."
    return render_template("login.html", setup=False, error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- Pages ----------
@app.route("/")
@auth.login_required
def dashboard():
    return render_template("dashboard.html", page="dashboard")


@app.route("/traffic")
@auth.login_required
def traffic():
    return render_template("traffic.html", page="traffic")


@app.route("/detection")
@auth.login_required
def detection_page():
    return render_template("detection.html", page="detection", trained=model.is_trained(),
                           features=model.get_features() if model.is_trained() else [])


@app.route("/alerts")
@auth.login_required
def alerts():
    return render_template("alerts.html", page="alerts")


@app.route("/reports")
@auth.login_required
def reports():
    stats = get_stats()
    dist = database.query("SELECT attack_type, COUNT(*) AS n FROM Security_Alerts GROUP BY attack_type ORDER BY n DESC")
    recent = database.query("SELECT * FROM Security_Alerts ORDER BY detected_at DESC LIMIT 8")
    return render_template("reports.html", page="reports", stats=stats, dist=dist, recent=recent,
                           metrics=model.get_metrics())


@app.route("/about")
@auth.login_required
def about():
    return render_template("about.html", page="about")


# ---------- API ----------
def get_stats():
    total = database.query("SELECT COUNT(*) AS n FROM Network_Traffic", one=True)["n"]
    sus = database.query("SELECT COUNT(*) AS n FROM Network_Traffic WHERE status='Suspicious'", one=True)["n"]
    return {"total": total, "suspicious": sus, "normal": total - sus,
            "normal_pct": round((total - sus) / total * 100, 1) if total else 0,
            "suspicious_pct": round(sus / total * 100, 1) if total else 0}


@app.route("/api/dashboard")
@auth.login_required
def api_dashboard():
    dist = database.query("SELECT attack_type, COUNT(*) AS n FROM Security_Alerts GROUP BY attack_type")
    timeline = database.query(
        "SELECT substr(timestamp,1,13) AS hour, "
        "SUM(CASE WHEN status='Normal' THEN 1 ELSE 0 END) AS normal, "
        "SUM(CASE WHEN status='Suspicious' THEN 1 ELSE 0 END) AS suspicious "
        "FROM Network_Traffic GROUP BY hour ORDER BY hour DESC LIMIT 24")
    recent = database.query("SELECT * FROM Security_Alerts ORDER BY detected_at DESC LIMIT 6")
    sources = database.query("SELECT data_source, COUNT(*) AS n FROM Network_Traffic GROUP BY data_source")
    return jsonify(stats=get_stats(), distribution=dist, timeline=timeline[::-1], recent=recent,
                   sources=sources, model_trained=model.is_trained())


@app.route("/api/demo/load", methods=["POST"])
@auth.login_required
def api_load_demo():
    if not model.is_trained():
        return jsonify(error="Model is not trained yet. Run: python ml/train_model.py"), 400
    detection.replay_sample_flows(300, data_source="demo", spread_hours=24)
    return jsonify(message="Loaded 300 demo flows (synthetic sample data, not real traffic).")


@app.route("/api/monitor/replay", methods=["POST"])
@auth.login_required
def api_replay():
    if not model.is_trained():
        return jsonify(error="Model is not trained yet. Run: python ml/train_model.py"), 400
    detection.replay_sample_flows(10, data_source="replay")
    return jsonify(message="Replayed 10 sample flows through the model.")


@app.route("/api/traffic")
@auth.login_required
def api_traffic():
    q, protocol, status = request.args.get("q", ""), request.args.get("protocol", ""), request.args.get("status", "")
    sql = ("SELECT t.*, d.category, d.risk_score FROM Network_Traffic t "
           "LEFT JOIN Detection_Results d ON d.traffic_id = t.id WHERE (t.src_ip LIKE ? OR t.dst_ip LIKE ?)")
    params = [f"%{q}%", f"%{q}%"]
    if protocol:
        sql += " AND t.protocol = ?"; params.append(protocol)
    if status:
        sql += " AND t.status = ?"; params.append(status)
    sql += " ORDER BY t.timestamp DESC LIMIT 200"
    return jsonify(database.query(sql, tuple(params)))


@app.route("/api/predict", methods=["POST"])
@auth.login_required
def api_predict():
    if not model.is_trained():
        return jsonify(error="Model is not trained yet. Run: python ml/train_model.py"), 400
    data = request.get_json(silent=True) or {}
    flow = {}
    for name in model.get_features():
        try:
            flow[name] = float(data.get(name, ""))
        except ValueError:
            return jsonify(error=f"'{name}' must be a number."), 400
    result = detection.analyze_flow(flow, data.get("src_ip") or "0.0.0.0", data.get("dst_ip") or "0.0.0.0",
                                    data.get("protocol") or "TCP", data_source="form")
    return jsonify(result)


@app.route("/api/alerts")
@auth.login_required
def api_alerts():
    q, severity, status = request.args.get("q", ""), request.args.get("severity", ""), request.args.get("status", "")
    sql = "SELECT * FROM Security_Alerts WHERE (src_ip LIKE ? OR attack_type LIKE ?)"
    params = [f"%{q}%", f"%{q}%"]
    if severity:
        sql += " AND severity = ?"; params.append(severity)
    if status:
        sql += " AND status = ?"; params.append(status)
    sql += " ORDER BY detected_at DESC LIMIT 200"
    return jsonify(database.query(sql, tuple(params)))


@app.route("/api/alerts/<int:alert_id>")
@auth.login_required
def api_alert_detail(alert_id):
    alert = database.query(
        "SELECT a.*, t.dst_ip, t.protocol, t.dst_port, t.packet_size, t.data_source FROM Security_Alerts a "
        "JOIN Network_Traffic t ON t.id = a.traffic_id WHERE a.id = ?", (alert_id,), one=True)
    return (jsonify(alert), 200) if alert else (jsonify(error="Alert not found"), 404)


@app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
@auth.login_required
def api_resolve(alert_id):
    database.execute("UPDATE Security_Alerts SET status = 'Resolved' WHERE id = ?", (alert_id,))
    return jsonify(ok=True)


@app.route("/reports/download")
@auth.login_required
def download_report():
    rows = database.query(
        "SELECT a.id, a.src_ip, t.dst_ip, t.protocol, a.attack_type, a.severity, a.risk_score, a.detected_at, a.status, "
        "t.data_source FROM Security_Alerts a JOIN Network_Traffic t ON t.id = a.traffic_id ORDER BY a.detected_at DESC")
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["alert_id", "src_ip", "dst_ip", "protocol", "attack_type", "severity", "risk_score",
                     "detected_at", "status", "data_source"])
    for r in rows:
        writer.writerow(list(r.values()))
    name = f"nids_report_{datetime.now():%Y%m%d_%H%M}.csv"
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


# ---------- Website Scanner ----------
@app.route("/website-scanner")
@auth.login_required
def website_scanner_page():
    return render_template("website_scanner.html", page="website_scanner")


def save_scan(url, scan_date, score, findings, status):
    """Save one scan in the Website_Scans table. Returns the new scan id, or None if saving failed."""
    try:
        return database.execute(
            "INSERT INTO Website_Scans (url, scan_date, security_score, findings, status) VALUES (?, ?, ?, ?, ?)",
            (url, scan_date, score, json.dumps(findings), status))
    except sqlite3.Error:
        app.logger.exception("Could not save website scan")
        return None


@app.route("/api/website-scan", methods=["POST"])
@auth.login_required
def api_website_scan():
    # Only JSON requests are accepted. A web page on another site cannot send these without our permission.
    if not request.is_json:
        return jsonify(error="Send the request as JSON."), 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("url"), str):
        return jsonify(error="Enter a website address."), 400
    if data.get("permission") is not True:
        return jsonify(error="Confirm that you own this website or have permission to scan it."), 400

    url = data["url"].strip()[:2048]
    started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        website_scanner.check_rate_limit(session["user"])     # rate limit per logged-in user
        result = website_scanner.run_scan(url)
    except website_scanner.RateLimitError as e:               # must come before ScanError
        return jsonify(error=str(e)), 429
    except website_scanner.ScanError as e:                    # invalid or blocked URL (messages are safe to show)
        save_scan(url, started, None, {"error": str(e)}, "Failed")
        return jsonify(error=str(e)), 400
    except OSError:                                           # network problems
        app.logger.exception("Network error during website scan")
        save_scan(url, started, None, {"error": "Network problem"}, "Failed")
        return jsonify(error="The scan stopped because of a network problem. Please try again later."), 502
    except Exception:                                         # anything unexpected: log it, show nothing internal
        app.logger.exception("Website scan crashed")
        return jsonify(error="The scan could not be completed. Please try again later."), 500

    scan_id = save_scan(url, result["scan_time"], result["score"], result, "Completed")
    return jsonify(scan_id=scan_id, saved=scan_id is not None, result=result)


@app.route("/api/website-scans")
@auth.login_required
def api_website_scans():
    """No parameter: the 20 most recent scans. With ?id=5: the full saved result of scan 5."""
    scan_id = request.args.get("id", type=int)
    try:
        if scan_id is not None:
            row = database.query("SELECT * FROM Website_Scans WHERE id = ?", (scan_id,), one=True)
            if row is None:
                return jsonify(error="Scan not found."), 404
            row["findings"] = json.loads(row["findings"]) if row["findings"] else None
            return jsonify(row)
        rows = database.query(
            "SELECT id, url, scan_date, security_score, status FROM Website_Scans ORDER BY id DESC LIMIT 20")
        return jsonify(rows)
    except (sqlite3.Error, ValueError):
        app.logger.exception("Could not load website scans")
        return jsonify(error="Could not load scan history."), 500


if __name__ == "__main__":
    app.run(debug=True)
