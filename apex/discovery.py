import json
import re
from concurrent.futures import ThreadPoolExecutor

COMMON_PATHS = [
    "", "/api", "/api/v1", "/api/v2", "/users", "/user", "/admin",
    "/login", "/auth", "/token", "/config", "/health", "/status",
    "/swagger.json", "/openapi.json", "/docs", "/graphql"
]

METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"]

PARAM_PATTERN = re.compile(r"\{[^}]+\}")


def discover_surface(session, base_url, output_file=None, threads=8, spec_path=None):
    print(f"[INF] Mapping attack surface on {base_url}")
    found = []
    urls = [base_url.rstrip("/") + path for path in COMMON_PATHS]

    def probe(url):
        try:
            r = session.get(url, timeout=8)
            if r.status_code != 404:
                return (url, r.status_code)
        except Exception:
            pass
        return None

    with ThreadPoolExecutor(max_workers=min(threads, len(urls))) as pool:
        for result in pool.map(probe, urls):
            if result:
                url, status = result
                entry = f"[EP] {url} [{status}]"
                print(entry)
                if output_file:
                    output_file.write(entry + "\n")
                found.append(url)

    allowed = check_methods(session, base_url, output_file)
    found.extend(e for e in discover_from_specs(session, base_url, found, output_file, spec_path) if e not in found)
    return {"endpoints": found, "allowed_methods": allowed}


def check_methods(session, url, output_file=None):
    try:
        r = session.options(url, timeout=8)
        allow = r.headers.get("Allow", "")
        if allow:
            entry = f"[MET] {url} allows: {allow}"
            print(entry)
            if output_file:
                output_file.write(entry + "\n")
            return allow.split(", ")
    except Exception:
        pass
    return []


def _fetch_spec(session, location):
    """Load a JSON spec from a URL or a local file path. Returns None on any failure."""
    try:
        if location.startswith("http://") or location.startswith("https://"):
            r = session.get(location, timeout=8)
            return r.json()
        with open(location) as f:
            return json.load(f)
    except Exception:
        return None


def parse_spec_endpoints(spec, base_url):
    """Turn an OpenAPI v3 or Swagger v2 document's `paths` into full, request-ready URLs.
    Path params like {id} are substituted with '1' so a GET doesn't just 404 immediately."""
    if not isinstance(spec, dict) or "paths" not in spec or not isinstance(spec["paths"], dict):
        return []

    prefix = ""
    servers = spec.get("servers")
    if servers and isinstance(servers, list) and servers[0].get("url"):
        prefix = servers[0]["url"]
    elif spec.get("basePath"):
        prefix = spec["basePath"]

    endpoints = []
    for path in spec["paths"]:
        resolved = PARAM_PATTERN.sub("1", path)
        if prefix.startswith("http"):
            full = prefix.rstrip("/") + resolved
        else:
            full = base_url.rstrip("/") + prefix.rstrip("/") + resolved
        endpoints.append(full)
    return endpoints


def discover_from_specs(session, base_url, already_found, output_file=None, spec_path=None):
    """Find and parse an OpenAPI/Swagger spec (explicit --spec, or one discovery already found)
    and fold its real, documented endpoints into the attack surface."""
    candidates = [spec_path] if spec_path else []
    candidates += [ep for ep in already_found if ep.endswith("swagger.json") or ep.endswith("openapi.json")]

    new_endpoints = []
    for location in candidates:
        spec = _fetch_spec(session, location)
        if not spec:
            continue
        for ep in parse_spec_endpoints(spec, base_url):
            if ep not in already_found and ep not in new_endpoints:
                new_endpoints.append(ep)
                entry = f"[EP] {ep} [from spec]"
                print(entry)
                if output_file:
                    output_file.write(entry + "\n")
    return new_endpoints
