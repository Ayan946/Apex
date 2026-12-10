"""Smoke tests for the baseline-gated and tightened checks. Run: python test_apex.py"""
from unittest.mock import MagicMock
from apex.checks import (
    check_auth_bypass, check_jwt_weak_secret, check_broken_function_auth,
    check_broken_object_auth, check_mass_assignment, check_excessive_data,
)
from apex.discovery import parse_spec_endpoints


def test_auth_bypass_skips_when_endpoint_is_already_public():
    session = MagicMock()
    baseline = MagicMock(status_code=200)
    assert check_auth_bypass(session, "http://x/api", baseline) == []


def test_auth_bypass_flags_when_bad_token_bypasses_protection():
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200)
    baseline = MagicMock(status_code=401)
    findings = check_auth_bypass(session, "http://x/api", baseline)
    assert len(findings) == 2


def test_jwt_weak_secret_skips_when_endpoint_is_already_public():
    session = MagicMock()
    baseline = MagicMock(status_code=200)
    assert check_jwt_weak_secret(session, "http://x/api", baseline) == []


def test_broken_object_auth_skips_when_every_id_returns_200():
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200)
    assert check_broken_object_auth(session, "http://x/api") == []


def test_broken_object_auth_flags_real_idor():
    def fake_get(u, timeout=8):
        return MagicMock(status_code=404 if "999999999" in u else 200)
    session = MagicMock()
    session.get.side_effect = fake_get
    findings = check_broken_object_auth(session, "http://x/api")
    assert len(findings) == 3


def test_broken_function_auth_flags_open_admin_endpoint():
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200)
    findings = check_broken_function_auth(session, ["http://x/admin"])
    assert findings[0]["vuln"] == "Broken Function Level Authorization"


def test_broken_function_auth_ignores_non_admin_endpoints():
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200)
    assert check_broken_function_auth(session, ["http://x/users"]) == []


def test_mass_assignment_flags_real_escalation():
    session = MagicMock()
    control = MagicMock(status_code=201)
    control.json.return_value = {"name": "apex-control", "isAdmin": False}
    test = MagicMock(status_code=201)
    test.json.return_value = {"name": "apex-control", "isAdmin": True}
    session.post.side_effect = [control, test]
    findings = check_mass_assignment(session, "http://x/api/users")
    assert len(findings) == 1


def test_mass_assignment_ignores_server_that_always_reports_admin_field():
    # If the control request (no privileged fields sent) ALSO shows isAdmin: True,
    # the server just always reports that field - not evidence of an escalation.
    session = MagicMock()
    control = MagicMock(status_code=201)
    control.json.return_value = {"name": "apex-control", "isAdmin": True}
    test = MagicMock(status_code=201)
    test.json.return_value = {"name": "apex-control", "isAdmin": True}
    session.post.side_effect = [control, test]
    assert check_mass_assignment(session, "http://x/api/users") == []


def test_mass_assignment_ignores_non_json_response():
    session = MagicMock()
    html_response = MagicMock(status_code=200)
    html_response.json.side_effect = ValueError("not json")
    session.post.side_effect = [html_response, html_response]
    assert check_mass_assignment(session, "http://x/api/users") == []


def test_excessive_data_flags_sensitive_json_key():
    session = MagicMock()
    r = MagicMock(status_code=200)
    r.json.return_value = {"user": {"name": "bob", "password": "hunter2"}}
    session.get.return_value = r
    findings = check_excessive_data(session, "http://x/api/me")
    assert "password" in findings[0]["detail"]


def test_excessive_data_ignores_non_json_text_containing_the_word_token():
    # The word "token" appearing in an HTML page (e.g. a CSRF meta tag) should NOT
    # trigger this anymore - only real JSON field names count.
    session = MagicMock()
    r = MagicMock(status_code=200)
    r.json.side_effect = ValueError("not json")
    session.get.return_value = r
    assert check_excessive_data(session, "http://x/page") == []


def test_parse_spec_substitutes_path_params_and_builds_full_urls():
    spec = {
        "basePath": "/api/v1",
        "paths": {"/users/{id}": {"get": {}}, "/orders": {"get": {}}}
    }
    endpoints = parse_spec_endpoints(spec, "http://target.com")
    assert "http://target.com/api/v1/users/1" in endpoints
    assert "http://target.com/api/v1/orders" in endpoints


def test_parse_spec_handles_absolute_server_url():
    spec = {
        "servers": [{"url": "https://api.target.com/v2"}],
        "paths": {"/widgets/{wid}": {"get": {}}}
    }
    endpoints = parse_spec_endpoints(spec, "http://target.com")
    assert endpoints == ["https://api.target.com/v2/widgets/1"]


if __name__ == "__main__":
    tests = [v for k, v in list(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"PASS: {t.__name__}")
    print(f"\nAll {len(tests)} smoke tests passed.")
