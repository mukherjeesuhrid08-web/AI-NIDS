-- AI-NIDS database tables (SQLite)
CREATE TABLE IF NOT EXISTS Users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS Network_Traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    dst_port INTEGER,
    packet_size INTEGER,
    timestamp TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Normal',   -- Normal / Suspicious
    data_source TEXT NOT NULL                -- demo / replay / form
);

CREATE TABLE IF NOT EXISTS Detection_Results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    traffic_id INTEGER NOT NULL,
    predicted_label TEXT NOT NULL,           -- Normal / Suspicious
    category TEXT NOT NULL,                  -- BENIGN, DoS, PortScan ...
    risk_score REAL NOT NULL,                -- 0 to 100
    created_at TEXT NOT NULL,
    FOREIGN KEY (traffic_id) REFERENCES Network_Traffic(id)
);

CREATE TABLE IF NOT EXISTS Security_Alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    traffic_id INTEGER NOT NULL,
    src_ip TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    severity TEXT NOT NULL,                  -- Low / Medium / High
    risk_score REAL NOT NULL,
    detected_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'New',      -- New / Resolved
    FOREIGN KEY (traffic_id) REFERENCES Network_Traffic(id)
);

-- Website Scanner: one row per scan
CREATE TABLE IF NOT EXISTS Website_Scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    scan_date TEXT NOT NULL,
    security_score INTEGER,
    findings TEXT,
    status TEXT NOT NULL
);
