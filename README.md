# AI-NIDS: AI-Powered Network Intrusion Detection System

Flask + SQLite + scikit-learn (Random Forest) + Chart.js SOC-style dashboard.

## Important: Netlify cannot run this app
Netlify only hosts static files (HTML/CSS/JS). This project has a Python backend, a database and an ML model, so deploy it on a host that runs Python: **Render** (recommended), Railway, or PythonAnywhere.

## Run locally (Windows)
```
cd AI-NIDS
py -3.12 -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python database.py
python ml/train_model.py
python app.py
```
Open http://127.0.0.1:5000. The first visit asks you to create the administrator account.

## Deploy on Render (free)
1. Push this folder to a GitHub repository.
2. On render.com: New > Blueprint (or Web Service) and select the repo. `render.yaml` sets the build (installs packages and trains the model) and start command (`gunicorn app:app`).
3. Open the URL Render gives you and create the admin account.
Note: the free tier has a temporary disk, so the SQLite data resets on redeploy or restart. That is fine for a demo. For persistent data use a Render disk or a hosted database.

## Website Scanner
Sidebar > Website Scanner. Enter a public website address, tick the permission box, and click Start scan.
It checks HTTPS, certificate validity and expiry, HTTP-to-HTTPS redirect, security headers, cookie flags and server information exposure, then shows a score, findings and fix recommendations. Scans are saved in the `Website_Scans` table and listed under Scan history.
- Safe and read-only: a few normal GET requests, no attack payloads, no password guessing, no port scanning.
- Only scan websites you own or have written permission to assess.
- Private and local addresses (localhost, 192.168.x.x, 10.x.x.x, cloud metadata) are blocked (SSRF protection), so a site running only on your own computer cannot be scanned. Redirects are re-checked at every step.
- Limit: 5 scans per 10 minutes per user.
- The score reflects configuration checks only. A missing header is a recommendation to review, not proof of a vulnerability.
- Files: `website_scanner.py` (logic), routes at the bottom of `app.py`, `templates/website_scanner.html`, `static/css/website_scanner.css`, `static/js/website_scanner.js`.

## Using real data (CIC-IDS2017)
Download the CSV files from the Canadian Institute for Cybersecurity and put them in `dataset/`, then run `python ml/train_model.py`. A sample of up to 40,000 rows per file is used to keep memory low. Without CSV files, a synthetic demo dataset is used and the Reports page labels the metrics as demo.

## Honesty notes
- Demo and replay traffic is synthetic, not captured from a network. The UI labels it.
- Demo metrics are near-perfect because the synthetic classes are easy to separate. Do not quote them as real accuracy.
- Only test on networks you own or have permission to test.

## File guide
app.py (routes) · database.py (SQLite helpers) · auth.py (login/hashing) · model.py (load model, predict) · detection.py (predict, save, create alerts) · ml/preprocess.py + ml/train_model.py (training) · database/database.sql (tables) · templates/ + static/ (frontend)
