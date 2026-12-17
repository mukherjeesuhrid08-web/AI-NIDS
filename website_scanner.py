"""website_scanner.py - safe, non-invasive website security checks.

What this file does NOT do: no SQL injection, no XSS payloads, no brute force,
no port scanning, no destructive tests. It only makes a few normal GET requests
and reads the headers, cookies and TLS certificate the server sends back.

Only scan websites you own or have written permission to assess.
"""
import http.client
import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime
from urllib.parse import urlsplit, urljoin

# ---------- Settings ----------
TIMEOUT = 6                # seconds for each network request
MAX_REDIRECTS = 5
SCAN_DEADLINE = 25         # stop following redirects after this many seconds
RATE_MAX = 5               # max scans ...
RATE_WINDOW = 600          # ... per 10 minutes, per user
USER_AGENT = "AI-NIDS-Scanner/1.0 (security self-check)"
PENALTY = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3}   # score points lost per failed check

_recent_scans = {}         # {user: [timestamps]}  (memory only, resets on restart)


class ScanError(Exception):
    """A problem we can explain to the user (bad URL, blocked address, ...)."""


class RateLimitError(ScanError):
    pass


# ---------- Rate limiting ----------
def check_rate_limit(user_key):
    now = time.time()
    recent = [t for t in _recent_scans.get(user_key, []) if now - t < RATE_WINDOW]
    if len(recent) >= RATE_MAX:
        wait = int(RATE_WINDOW - (now - recent[0]))
        raise RateLimitError(f"Too many scans. You can scan again in {wait} seconds.")
    recent.append(now)
    _recent_scans[user_key] = recent


# ---------- URL validation and SSRF protection ----------
def clean_url(raw):
    """Check the URL is safe to use. Returns (scheme, host, port, path)."""
    raw = (raw or "").strip()
    if not raw or len(raw) > 2048:
        raise ScanError("Enter a website address, for example https://example.com")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ScanError("Only http:// and https:// addresses can be scanned.")
    if parts.username or parts.password:
        raise ScanError("Addresses with a username or password are not allowed.")
    if not parts.hostname:
        raise ScanError("That address has no website name in it.")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise ScanError("That address has an invalid port number.")
    if port not in (80, 443):
        raise ScanError("Only the standard ports 80 and 443 can be scanned.")
    try:
        host = parts.hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise ScanError("That website name is not valid.")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return parts.scheme, host, port, path


def resolve_public_ip(host):
    """Look up the host and refuse anything that is not a public internet address.
    This blocks localhost, 10.x, 192.168.x, 172.16-31.x, 169.254.x (cloud metadata) and similar (SSRF)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ScanError("Could not find that website. Check the address and try again.")
    addresses = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise ScanError("Blocked: that address points to a private or local network. "
                            "Only public websites can be scanned.")
        addresses.append(ip)
    addresses.sort(key=lambda a: a.version)      # prefer IPv4
    return str(addresses[0])


# ---------- Connections that use the IP we already checked ----------
# (We connect to the checked IP ourselves, so DNS cannot change the answer between check and use.)
class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self.pinned_ip = ip

    def connect(self):
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self.pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


# Certificate problems are judged separately in probe_tls(), so this context only reads headers.
_header_context = ssl.create_default_context()
_header_context.check_hostname = False
_header_context.verify_mode = ssl.CERT_NONE


def fetch(scheme, host, port, path, follow, deadline):
    """One GET request (optionally following redirects safely). Returns a dict."""
    hops = 0
    note = ""
    while True:
        ip = resolve_public_ip(host)
        if scheme == "https":
            conn = PinnedHTTPSConnection(host, port, ip, TIMEOUT, _header_context)
        else:
            conn = PinnedHTTPConnection(host, port, ip, TIMEOUT)
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
            resp = conn.getresponse()          # we read only the headers, never the page body
            status, headers = resp.status, resp.msg
        except (OSError, http.client.HTTPException) as e:
            return {"error": str(e) or e.__class__.__name__}
        finally:
            conn.close()

        location = headers.get("Location")
        if follow and status in (301, 302, 303, 307, 308) and location:
            hops += 1
            if hops > MAX_REDIRECTS or time.time() > deadline:
                note = "Stopped following redirects (too many or too slow)."
                break
            try:                                # every redirect target is validated again
                scheme, host, port, path = clean_url(urljoin(f"{scheme}://{host}{path}", location))
            except ScanError:
                note = "A redirect pointed to a blocked or invalid address and was not followed."
                break
            continue
        break
    return {"error": None, "status": status, "headers": headers, "scheme": scheme,
            "host": host, "final_url": f"{scheme}://{host}{path}", "note": note}


def probe_tls(host, ip):
    """Open one TLS connection on port 443 with full certificate checking."""
    context = ssl.create_default_context()
    try:
        sock = socket.create_connection((ip, 443), timeout=TIMEOUT)
        tls = context.wrap_socket(sock, server_hostname=host)
        info = {"reachable": True, "verified": True, "cert": tls.getpeercert(), "version": tls.version()}
        tls.close()
        return info
    except ssl.SSLCertVerificationError as e:
        return {"reachable": True, "verified": False, "reason": e.verify_message or str(e)}
    except (OSError, ssl.SSLError) as e:
        return {"reachable": False, "verified": False, "reason": str(e) or e.__class__.__name__}


# ---------- Result helpers ----------
def add(checks, category, name, status, severity, detail, fix=""):
    """status: pass / fail / skipped.  severity only matters when status is fail."""
    checks.append({"category": category, "name": name, "status": status, "severity": severity,
                   "detail": detail, "recommendation": fix if status == "fail" else ""})


def skip_all(checks, category, names, why):
    for n in names:
        add(checks, category, n, "skipped", "Low", why)


# ---------- The checks ----------
def check_https_and_certificate(checks, tls):
    c = "HTTPS and certificate"
    if not tls["reachable"]:
        add(checks, c, "HTTPS available", "fail", "Critical",
            "Could not open an HTTPS connection on port 443 (" + tls["reason"] + ").",
            "Enable HTTPS with a free certificate (for example Let's Encrypt) and serve the site over HTTPS.")
        skip_all(checks, c, ["Certificate is valid and trusted", "Certificate expiry", "Modern TLS version"],
                 "Skipped because HTTPS is not available.")
        return
    add(checks, c, "HTTPS available", "pass", "Low", "The site accepts HTTPS connections.")

    if not tls["verified"]:
        reason = tls["reason"]
        severity = "Critical" if "expired" in reason.lower() else "High"
        add(checks, c, "Certificate is valid and trusted", "fail", severity,
            "The certificate could not be verified: " + reason + ".",
            "Install a certificate from a trusted authority that matches your domain name and has not expired.")
        skip_all(checks, c, ["Certificate expiry", "Modern TLS version"], "Skipped because the certificate could not be verified.")
        return
    add(checks, c, "Certificate is valid and trusted", "pass", "Low", "The certificate is trusted and matches the domain name.")

    expires = ssl.cert_time_to_seconds(tls["cert"]["notAfter"])
    days = int((expires - time.time()) // 86400)
    if days <= 7:
        add(checks, c, "Certificate expiry", "fail", "High", f"The certificate expires in {days} days.",
            "Renew the certificate now and set up automatic renewal.")
    elif days < 30:
        add(checks, c, "Certificate expiry", "fail", "Medium", f"The certificate expires in {days} days.",
            "Renew the certificate soon and set up automatic renewal.")
    else:
        add(checks, c, "Certificate expiry", "pass", "Low", f"The certificate is valid for another {days} days.")

    if tls["version"] in ("TLSv1.2", "TLSv1.3"):
        add(checks, c, "Modern TLS version", "pass", "Low", f"The connection used {tls['version']}.")
    else:
        add(checks, c, "Modern TLS version", "fail", "Medium", f"The connection used {tls['version']}.",
            "Disable old TLS versions and allow only TLS 1.2 and TLS 1.3.")


def check_http_redirect(checks, host, deadline):
    c = "HTTP to HTTPS redirect"
    r = fetch("http", host, 80, "/", follow=False, deadline=deadline)
    name = "HTTP redirects to HTTPS"
    if r["error"]:
        add(checks, c, name, "pass", "Low", "Plain HTTP (port 80) did not answer, so there is no insecure version to redirect.")
        return
    location = r["headers"].get("Location", "")
    if r["status"] in (301, 302, 307, 308) and urlsplit(location).scheme == "https":
        add(checks, c, name, "pass", "Low", f"HTTP requests are redirected to HTTPS (status {r['status']}).")
    else:
        add(checks, c, name, "fail", "Medium", f"The HTTP version answered with status {r['status']} and did not redirect to HTTPS.",
            "Redirect all HTTP requests to HTTPS with a 301 redirect in your web server settings.")


def check_headers(checks, page):
    c = "Security headers"
    h = page["headers"]
    is_https = page["scheme"] == "https"
    not_set = " This is a recommended hardening header. Its absence is not an attack by itself."

    if is_https:
        if h.get("Strict-Transport-Security"):
            add(checks, c, "Strict-Transport-Security (HSTS)", "pass", "Medium", "HSTS is set.")
        else:
            add(checks, c, "Strict-Transport-Security (HSTS)", "fail", "Medium", "HSTS header is not set." + not_set,
                "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains")
    else:
        skip_all(checks, c, ["Strict-Transport-Security (HSTS)"], "Skipped because the page was loaded over HTTP.")

    csp = h.get("Content-Security-Policy", "")
    if csp:
        add(checks, c, "Content-Security-Policy", "pass", "Medium", "A Content-Security-Policy is set.")
    else:
        add(checks, c, "Content-Security-Policy", "fail", "Medium", "Content-Security-Policy is not set." + not_set,
            "Add a Content-Security-Policy that lists the sources your pages may load scripts and styles from.")

    if h.get("X-Frame-Options") or "frame-ancestors" in csp.lower():
        add(checks, c, "Clickjacking protection", "pass", "Medium", "X-Frame-Options or CSP frame-ancestors is set.")
    else:
        add(checks, c, "Clickjacking protection", "fail", "Medium", "Neither X-Frame-Options nor CSP frame-ancestors is set." + not_set,
            "Add: X-Frame-Options: DENY (or SAMEORIGIN), or a CSP frame-ancestors rule.")

    if h.get("X-Content-Type-Options", "").lower() == "nosniff":
        add(checks, c, "X-Content-Type-Options", "pass", "Low", "nosniff is set.")
    else:
        add(checks, c, "X-Content-Type-Options", "fail", "Low", "X-Content-Type-Options: nosniff is not set." + not_set,
            "Add: X-Content-Type-Options: nosniff")

    for header, fix in (("Referrer-Policy", "Add: Referrer-Policy: strict-origin-when-cross-origin"),
                        ("Permissions-Policy", "Add a Permissions-Policy that turns off browser features you do not use, e.g. camera=(), microphone=()")):
        if h.get(header):
            add(checks, c, header, "pass", "Low", header + " is set.")
        else:
            add(checks, c, header, "fail", "Low", header + " is not set." + not_set, fix)


def check_cookies(checks, page):
    c = "Cookies"
    cookies = page["headers"].get_all("Set-Cookie") or []
    names = ["Cookies use the Secure flag", "Cookies use HttpOnly", "Cookies use SameSite"]
    if not cookies:
        for n in names:
            add(checks, c, n, "pass", "Low", "This page did not set any cookies, so there is nothing to check.")
        return
    problems = {"Secure": [], "HttpOnly": [], "SameSite": []}
    for cookie in cookies:
        cookie_name = cookie.split("=")[0].strip()      # we only keep the NAME, never the value
        flags = cookie.lower()
        if "secure" not in flags:
            problems["Secure"].append(cookie_name)
        if "httponly" not in flags:
            problems["HttpOnly"].append(cookie_name)
        if "samesite" not in flags:
            problems["SameSite"].append(cookie_name)
    rules = [("Secure", names[0], "Medium", "Add the Secure flag so cookies are only sent over HTTPS."),
             ("HttpOnly", names[1], "Medium", "Add HttpOnly to cookies that JavaScript does not need to read (especially session cookies)."),
             ("SameSite", names[2], "Low", "Add SameSite=Lax (or Strict) to reduce cross-site request risks.")]
    for flag, name, severity, fix in rules:
        if problems[flag]:
            add(checks, c, name, "fail", severity,
                f"{len(problems[flag])} of {len(cookies)} cookies lack {flag}: " + ", ".join(problems[flag][:5])
                + ". Some cookies are meant to be readable by scripts, so review each one.", fix)
        else:
            add(checks, c, name, "pass", "Low", f"All {len(cookies)} cookies have {flag}.")


def check_server_info(checks, page):
    c = "Information exposure"
    h = page["headers"]
    server = h.get("Server", "")
    if re.search(r"\d+\.\d+", server):
        add(checks, c, "Server version not exposed", "fail", "Low", f"The Server header reveals a version: {server}.",
            "Hide the version number in your web server settings (for example ServerTokens Prod in Apache, server_tokens off in Nginx).")
    else:
        add(checks, c, "Server version not exposed", "pass", "Low",
            "The Server header does not show a version number." if server else "No Server header is sent.")
    powered = h.get("X-Powered-By") or h.get("X-AspNet-Version")
    if powered:
        add(checks, c, "Technology details not exposed", "fail", "Low", f"The response reveals technology details: {powered}.",
            "Remove the X-Powered-By and X-AspNet-Version headers.")
    else:
        add(checks, c, "Technology details not exposed", "pass", "Low", "No X-Powered-By or X-AspNet-Version header is sent.")


def check_basic_config(checks, page):
    c = "Basic configuration"
    h = page["headers"]
    hsts = h.get("Strict-Transport-Security", "")
    match = re.search(r"max-age=(\d+)", hsts, re.I)
    if not hsts:
        skip_all(checks, c, ["HSTS lasts at least 6 months"], "Skipped because HSTS is not set.")
    elif match and int(match.group(1)) >= 15552000:
        add(checks, c, "HSTS lasts at least 6 months", "pass", "Low", f"HSTS max-age is {match.group(1)} seconds.")
    else:
        add(checks, c, "HSTS lasts at least 6 months", "fail", "Low", "HSTS max-age is missing or shorter than 6 months.",
            "Use max-age=31536000 (one year) or more.")
    if h.get("Access-Control-Allow-Origin") == "*":
        add(checks, c, "CORS is not open to every website", "fail", "Low",
            "Access-Control-Allow-Origin is * (any website can read responses). This is normal for public files and APIs, so review it.",
            "If this page returns private data, allow only the specific origins you trust.")
    else:
        add(checks, c, "CORS is not open to every website", "pass", "Low", "No wildcard CORS header was found.")


# ---------- Main function ----------
def run_scan(raw_url):
    """Run every check and return one result dictionary. Raises ScanError for problems we can explain."""
    deadline = time.time() + SCAN_DEADLINE
    scheme, host, port, path = clean_url(raw_url)
    ip = resolve_public_ip(host)           # SSRF check happens before any request

    checks = []
    tls = probe_tls(host, ip)
    check_https_and_certificate(checks, tls)
    check_http_redirect(checks, host, deadline)

    # Load the page over HTTPS if possible (otherwise HTTP) to read headers and cookies.
    if tls["reachable"]:
        page = fetch("https", host, 443, path, follow=True, deadline=deadline)
    else:
        page = fetch("http", host, 80, path, follow=True, deadline=deadline)

    if page["error"]:
        why = "Skipped because the page could not be loaded: " + page["error"]
        skip_all(checks, "Security headers", ["Security headers"], why)
        skip_all(checks, "Cookies", ["Cookie attributes"], why)
        skip_all(checks, "Information exposure", ["Server information"], why)
        skip_all(checks, "Basic configuration", ["Basic configuration"], why)
        final_url = f"{scheme}://{host}{path}"
    else:
        check_headers(checks, page)
        check_cookies(checks, page)
        check_server_info(checks, page)
        check_basic_config(checks, page)
        final_url = page["final_url"]

    failed = [x for x in checks if x["status"] == "fail"]
    passed = [x for x in checks if x["status"] == "pass"]
    skipped = [x for x in checks if x["status"] == "skipped"]
    counts = {s: sum(1 for x in failed if x["severity"] == s) for s in ("Critical", "High", "Medium", "Low")}
    score = max(0, 100 - sum(PENALTY[x["severity"]] for x in failed))
    return {
        "url": raw_url.strip(), "final_url": final_url,
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "score": score, "total_checks": len(passed) + len(failed),
        "passed": len(passed), "failed": len(failed), "skipped": len(skipped),
        "severity_counts": counts, "checks": checks,
        "note": page.get("note", "") if not page["error"] else "",
    }
