import time
import jwt
import warnings
from concurrent.futures import ThreadPoolExecutor
warnings.filterwarnings("ignore")

HEADERS = {"User-Agent": "apex/1.0"}

ADMIN_PATH_MARKERS = ["/admin", "/config"]
SSRF_MARKERS = ["ami-id", "instance-id", "security-credentials"]
SENSITIVE_KEYS = {"password", "secret", "api_key", "apikey", "ssn", "credit_card", "private_key"}

# Specific, low-noise DB error fingerprints. Deliberately not generic words like
# "sql" or "error" - those show up in normal API responses and cause false positives.
SQLI_ERROR_SIGNATURES = [
    "you have an error in your sql syntax", "unclosed quotation mark",
    "sqlite3.operationalerror", "pg_query(): query failed",
    "ora-00933", "mysql_fetch_array", "quoted string not properly terminated",
]


def run_all_checks(anon_session, auth_session, idor_session, url,
                    discovered_endpoints=None, output_file=None, threads=8):
    """anon_session: no credentials at all - used for the two checks that specifically
       test what an outsider with zero/garbage auth can do.
       auth_session: the primary user's session (falls back to anon if no token given) -
       used for checks that need a legitimate, logged-in vantage point.
       idor_session: the "other user" session - a second account's token if provided,
       else falls back to auth_session, else anon - used to prove cross-user access."""
    findings = []
    discovered_endpoints = discovered_endpoints or []

    try:
        baseline = anon_session.get(url, timeout=8)
    except Exception:
        baseline = None

    checks = [
        lambda: check_auth_bypass(anon_session, url, baseline),
        lambda: check_jwt_weak_secret(anon_session, url, baseline),
        lambda: check_broken_object_auth(idor_session, url),
        lambda: check_broken_function_auth(idor_session, discovered_endpoints),
        lambda: check_mass_assignment(auth_session, url),
        lambda: check_sqli(auth_session, url),
        lambda: check_excessive_data(auth_session, url),
        lambda: check_rate_limiting(auth_session, url),
        lambda: check_ssrf(auth_session, url),
        lambda: check_security_misconfig(anon_session, url),
    ]

    # Checks run concurrently but results are collected via executor.map, which preserves
    # input order - so printed output stays clean and deterministic, not interleaved.
    with ThreadPoolExecutor(max_workers=min(threads, len(checks))) as pool:
        for results in pool.map(lambda fn: fn(), checks):
            for r in results:
                findings.append(r)
                entry = f"[{r['severity']}] {r['vuln']} — {r['detail']}"
                print(entry)
                if output_file:
                    output_file.write(entry + "\n")

    return findings


def _finding(vuln, severity, detail):
    return {"vuln": vuln, "severity": severity, "detail": detail}


def _baseline_status(baseline):
    return baseline.status_code if baseline is not None else None


def _collect_sensitive_keys(data, found):
    if isinstance(data, dict):
        for k, v in data.items():
            if str(k).lower() in SENSITIVE_KEYS:
                found.add(str(k).lower())
            _collect_sensitive_keys(v, found)
    elif isinstance(data, list):
        for item in data:
            _collect_sensitive_keys(item, found)


# API1:2023 - Broken Object Level Authorization (BOLA/IDOR)
def check_broken_object_auth(session, url):
    out = []
    try:
        decoy = session.get(f"{url.rstrip('/')}/999999999", timeout=8)
    except Exception:
        return out
    if decoy.status_code == 200:
        return out  # every id returns 200 here; status code carries no auth signal

    for oid in ["1", "2", "100"]:
        try:
            r = session.get(f"{url.rstrip('/')}/{oid}", timeout=8)
            if r.status_code == 200:
                out.append(_finding("Broken Object Level Auth (IDOR)", "HIGH",
                    f"Accessed object id={oid} without proper authorization"))
        except Exception:
            continue
    return out


# API2:2023 - Broken Authentication
def check_auth_bypass(session, url, baseline):
    out = []
    if _baseline_status(baseline) == 200:
        return out  # endpoint is already public; a bad token can't "bypass" anything

    bad_headers = [{"Authorization": "Bearer null"}, {"Authorization": "Bearer undefined"}]
    for h in bad_headers:
        try:
            r = session.get(url, headers=h, timeout=8)
            if r.status_code == 200:
                out.append(_finding("Broken Authentication", "CRITICAL",
                    f"Accepted invalid token: {h['Authorization']}"))
        except Exception:
            continue
    return out


# JWT weak secret (supports API2)
def check_jwt_weak_secret(session, url, baseline):
    out = []
    if _baseline_status(baseline) == 200:
        return out

    for secret in ["secret", "password", "123456", "admin"]:
        try:
            token = jwt.encode({"user": "admin", "role": "admin"}, secret, algorithm="HS256")
            r = session.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=8)
            if r.status_code == 200:
                out.append(_finding("Weak JWT Secret", "CRITICAL",
                    f"Server accepted JWT signed with weak secret '{secret}'"))
        except Exception:
            continue
    return out


# API5:2023 - Broken Function Level Authorization
def check_broken_function_auth(session, discovered_endpoints):
    out = []
    for ep in discovered_endpoints:
        if not any(marker in ep for marker in ADMIN_PATH_MARKERS):
            continue
        try:
            r = session.get(ep, timeout=8)
            if r.status_code == 200:
                out.append(_finding("Broken Function Level Authorization", "HIGH",
                    f"Admin-level endpoint reachable without proper authorization: {ep}"))
        except Exception:
            continue
    return out


# API3:2023 - Broken Object Property Level Authorization (mass assignment)
def check_mass_assignment(session, url):
    out = []
    control_payload = {"name": "apex-control"}
    priv_payload = {"name": "apex-control", "role": "admin", "isAdmin": True, "is_admin": True}
    try:
        control = session.post(url, json=control_payload, timeout=8)
        test = session.post(url, json=priv_payload, timeout=8)
    except Exception:
        return out
    if test.status_code not in (200, 201):
        return out

    try:
        test_data = test.json()
    except Exception:
        return out  # can't verify reflected fields without structured JSON; don't guess

    escalated = False
    if isinstance(test_data, dict):
        if test_data.get("isAdmin") is True or test_data.get("is_admin") is True:
            escalated = True
        if str(test_data.get("role", "")).lower() == "admin":
            escalated = True

    if not escalated:
        return out

    # Confirm the control request (no privileged fields sent) didn't already show the same
    # thing by default - that would mean the server always reports isAdmin, not that it
    # accepted our escalation attempt.
    try:
        control_data = control.json()
    except Exception:
        control_data = {}
    already_admin_by_default = (
        isinstance(control_data, dict)
        and (control_data.get("isAdmin") is True or control_data.get("is_admin") is True
             or str(control_data.get("role", "")).lower() == "admin")
    )
    if not already_admin_by_default:
        out.append(_finding("Mass Assignment", "HIGH",
            "Server accepted and reflected unrequested privileged fields (role/isAdmin) in the response body"))
    return out


# Injection - error-based and blind/time-based SQLi
def check_sqli(session, url):
    out = []
    for p in ["'", "' OR '1'='1"]:
        try:
            r = session.get(url, params={"id": p}, timeout=8)
            if any(sig in r.text.lower() for sig in SQLI_ERROR_SIGNATURES):
                out.append(_finding("Injection (Error-based SQLi)", "CRITICAL",
                    f"Database error signature triggered with payload: {p}"))
        except Exception:
            continue

    # Blind/time-based: a payload that only causes a delay if it's actually interpreted as SQL.
    try:
        start = time.time()
        session.get(url, params={"id": "1"}, timeout=8)
        baseline_elapsed = time.time() - start

        start = time.time()
        session.get(url, params={"id": "1' AND SLEEP(5)-- -"}, timeout=12)
        delayed_elapsed = time.time() - start

        if delayed_elapsed - baseline_elapsed > 4:
            out.append(_finding("Injection (Blind/Time-based SQLi)", "CRITICAL",
                "Response took ~5s longer after a SLEEP(5) payload, consistent with blind SQL injection"))
    except Exception:
        pass
    return out


# API3:2023 - Excessive Data Exposure
def check_excessive_data(session, url):
    out = []
    try:
        r = session.get(url, timeout=8)
    except Exception:
        return out

    try:
        data = r.json()
    except Exception:
        return out  # only trust structured JSON field names, not raw-text keyword matches

    found = set()
    _collect_sensitive_keys(data, found)
    if found:
        out.append(_finding("Excessive Data Exposure", "HIGH",
            f"Response JSON exposes sensitive field names: {', '.join(sorted(found))}"))
    return out


# API4:2023 - Unrestricted Resource Consumption (rate limiting)
def check_rate_limiting(session, url):
    out = []
    try:
        codes = [session.get(url, timeout=8).status_code for _ in range(10)]
        if 429 not in codes:
            out.append(_finding("No Rate Limiting", "MEDIUM",
                "No HTTP 429 after 10 rapid requests"))
    except Exception:
        pass
    return out


# API7:2023 - Server Side Request Forgery
def check_ssrf(session, url):
    out = []
    probes = ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1/"]
    for probe in probes:
        try:
            r = session.get(url, params={"url": probe}, timeout=8)
            if any(m in r.text.lower() for m in SSRF_MARKERS):
                out.append(_finding("Server Side Request Forgery", "CRITICAL",
                    f"Server fetched internal resource via 'url' param: {probe}"))
        except Exception:
            continue
    return out


# API8:2023 - Security Misconfiguration
def check_security_misconfig(session, url):
    out = []
    try:
        r = session.get(url, timeout=8)
        required = ["X-Content-Type-Options", "Strict-Transport-Security"]
        missing = [h for h in required if h not in r.headers]
        if missing:
            out.append(_finding("Security Misconfiguration", "LOW",
                f"Missing headers: {', '.join(missing)}"))
        if url.startswith("http://"):
            out.append(_finding("Security Misconfiguration", "MEDIUM", "API served over HTTP, not HTTPS"))
    except Exception:
        pass
    return out
