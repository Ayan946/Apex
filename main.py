import argparse
import requests
from apex.discovery import discover_surface
from apex.checks import run_all_checks, HEADERS

BANNER = """
\033[35m
  _    ____  _______  __
   / \\  |  _ \\| ____\\ \\/ /
  / _ \\ | |_) |  _|  \\  / 
 / ___ \\|  __/| |___ /  \\ 
/_/   \\_\\_|   |_____/_/\\_\\
\033[0m
\033[90m        API Security Scanner\033[0m
"""


def parse_args():
    p = argparse.ArgumentParser(prog="apex", description="OWASP API Top 10 Scanner")
    p.add_argument("-t", "--target", required=True, help="Target API base URL")
    p.add_argument("-o", "--output", help="Save output to file")
    p.add_argument("--token", help="Bearer token for an authenticated primary user")
    p.add_argument("--token2", help="Bearer token for a second user account, used to prove cross-user IDOR/BFLA")
    p.add_argument("--spec", help="Path or URL to an OpenAPI/Swagger JSON spec to drive discovery")
    p.add_argument("--threads", type=int, default=8, help="Concurrent worker threads (default: 8)")
    return p.parse_args()


def print_summary(findings, output_file=None):
    sev_count = {}
    for f in findings:
        sev_count[f["severity"]] = sev_count.get(f["severity"], 0) + 1

    lines = ["", "[INF] ─────────────────────────────────────", "[INF] Scan completed"]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        lines.append(f"[INF] {sev}: {sev_count.get(sev, 0)}")
    lines.append(f"[INF] Total findings: {len(findings)}")
    lines.append("[INF] ─────────────────────────────────────")

    for line in lines:
        print(line)
        if output_file:
            output_file.write(line + "\n")


def _build_sessions(args):
    """anon: never carries a token, used for 'can an outsider get in' checks.
       auth: the primary user's token if given, else behaves exactly like anon.
       idor: a second user's token if given, else falls back to the primary token,
       else behaves like anon - this is the 'am I seeing someone else's data' identity."""
    anon = requests.Session()
    anon.headers.update(HEADERS)

    auth = requests.Session()
    auth.headers.update(HEADERS)
    if args.token:
        auth.headers.update({"Authorization": f"Bearer {args.token}"})

    idor = requests.Session()
    idor.headers.update(HEADERS)
    if args.token2:
        idor.headers.update({"Authorization": f"Bearer {args.token2}"})
    elif args.token:
        idor.headers.update({"Authorization": f"Bearer {args.token}"})

    return anon, auth, idor


def main():
    print(BANNER)
    args = parse_args()
    target = args.target if args.target.startswith("http") else f"http://{args.target}"

    output_file = open(args.output, "w") if args.output else None
    anon_session, auth_session, idor_session = _build_sessions(args)

    try:
        print(f"[INF] Target: {target}\n")
        # Discovery uses whatever's most privileged available, so a logged-in crawl
        # can surface endpoints an anonymous one never would.
        surface = discover_surface(auth_session, target, output_file, threads=args.threads, spec_path=args.spec)
        print()
        findings = run_all_checks(anon_session, auth_session, idor_session, target,
                                   surface["endpoints"], output_file, threads=args.threads)
        print_summary(findings, output_file)
    finally:
        if output_file:
            print(f"\n[INF] Output saved to {args.output}")
            output_file.close()


if __name__ == "__main__":
    main()
