<img width="921" height="398" alt="image" src="https://github.com/user-attachments/assets/a1f9ddf1-fd77-438f-9a23-b1b501ea7c7c" />



# Apex

A CLI-driven API security scanner testing REST APIs against the OWASP API Security Top 10. Maps the attack surface — including OpenAPI/Swagger-aware discovery — then runs targeted, concurrent checks for broken auth, weak JWT secrets, IDOR, mass assignment, and more.

## Features

- Attack surface discovery — multithreaded probing of common API paths plus OpenAPI/Swagger spec parsing for real, documented endpoints
- Authenticated scanning — test behind a login with `--token`, not just anonymous endpoints
- Cross-account IDOR/BFLA proof — pass a second user's token with `--token2` to prove one user can reach another's data or admin functions, not just guess from status codes
- Broken Object Level Authorization (IDOR) — API1:2023
- Broken Authentication + weak JWT secret detection — API2:2023
- Mass Assignment detection, JSON-verified to avoid false positives — API3:2023
- Excessive Data Exposure, JSON-field-aware — API3:2023
- No Rate Limiting — API4:2023
- Broken Function Level Authorization — API5:2023
- Server Side Request Forgery — API7:2023
- Error-based and blind/time-based SQL injection detection
- Security Misconfiguration — missing headers, HTTP vs HTTPS
- Multithreaded execution across discovery and checks
- Clean, progressive nuclei-style terminal output
- Optional output file saving

## Installation

```bash
git clone https://github.com/Ayan946/Apex.git
cd Apex
python3 -m venv venv
source venv/bin/activate
pip install -e .
```

## Usage

```bash
apex -t http://target.com/api/endpoint
```

Authenticated scan:
```bash
apex -t http://target.com/api/endpoint --token EYJ...
```

Cross-account IDOR/BFLA proof (two real user tokens):
```bash
apex -t http://target.com/api/endpoint --token EYJ_USER_A --token2 EYJ_USER_B
```

Feed it a known OpenAPI/Swagger spec directly:
```bash
apex -t http://target.com/api --spec ./openapi.json
```

Tune concurrency and save output:
```bash
apex -t http://target.com/api/endpoint --threads 16 -o results.txt
```

## Help

```bash
apex --help
```

```
usage: apex [-h] -t TARGET [-o OUTPUT] [--token TOKEN] [--token2 TOKEN2]
            [--spec SPEC] [--threads THREADS]

OWASP API Top 10 Scanner

options:
  -h, --help            show this help message and exit
  -t TARGET, --target TARGET
                        Target API base URL
  -o OUTPUT, --output OUTPUT
                        Save output to file
  --token TOKEN         Bearer token for an authenticated primary user
  --token2 TOKEN2       Bearer token for a second user account, used to
                        prove cross-user IDOR/BFLA
  --spec SPEC           Path or URL to an OpenAPI/Swagger JSON spec to
                        drive discovery
  --threads THREADS     Concurrent worker threads (default: 8)
```

## Sample Output

```
[INF] Mapping attack surface on http://target.com/api
[EP] http://target.com/api [200]
[EP] http://target.com/api/v1/widgets/1 [from spec]
[CRITICAL] Broken Authentication — Accepted invalid token: Bearer null
[CRITICAL] Weak JWT Secret — Server accepted JWT signed with weak secret 'secret'
[HIGH] Broken Object Level Auth (IDOR) — Accessed object id=1 without proper authorization
[HIGH] Mass Assignment — Server accepted and reflected unrequested privileged fields (role/isAdmin) in the response body
[MEDIUM] No Rate Limiting — No HTTP 429 after 10 rapid requests
[INF] Scan completed
[INF] CRITICAL: 6
[INF] Total findings: 15
```

## How authentication is modeled

apex runs each scan with three identities, built automatically from the flags you pass:

| Session | Carries | Used for |
|---|---|---|
| anonymous | no token, ever | auth bypass, weak JWT secret, security misconfig — "can an outsider get in at all" |
| authenticated (`--token`) | primary user's token (falls back to anonymous if omitted) | mass assignment, SQLi, excessive data, rate limiting, SSRF |
| cross-account (`--token2`) | second user's token, else falls back to `--token`, else anonymous | IDOR and BFLA — proves broken authorization with a real but wrong identity, not just an anonymous guess |

Running with no flags at all behaves exactly as before — fully backward-compatible.

## OWASP API Top 10 Coverage

| Category | Status |
|----------|--------|
| API1:2023 Broken Object Level Authorization | ✅ |
| API2:2023 Broken Authentication | ✅ |
| API3:2023 Broken Object Property Level Authorization | ✅ |
| API4:2023 Unrestricted Resource Consumption | ✅ |
| API5:2023 Broken Function Level Authorization | ✅ |
| API6:2023 Unrestricted Access to Sensitive Business Flows | ⚠️ Not yet implemented |
| API7:2023 Server Side Request Forgery | ✅ |
| API8:2023 Security Misconfiguration | ✅ |
| API9:2023 Improper Inventory Management | ✅ (discovery + OpenAPI/Swagger spec parsing) |
| API10:2023 Unsafe Consumption of APIs | ⚠️ Not yet implemented |

## Tests

14 mock-based smoke tests cover the baseline-gated checks, the tightened mass-assignment/excessive-data logic, and OpenAPI spec parsing:

```bash
python3 test_apex.py
```

## Disclaimer
