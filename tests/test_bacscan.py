import json, os, threading
import pytest
from bacscan.client import HttpClient
from bacscan.compare import evidence_score, similarity
from bacscan.config import identities_from, endpoints_from
from bacscan.importers import from_openapi, from_har, from_burp_xml
from bacscan.lab import serve
from bacscan.models import Endpoint, Identity, Response
from bacscan.reporters import write_report
from bacscan.scanner import Scanner
from bacscan.security import enforce_scope, redact, ScopeError

@pytest.fixture(scope="module")
def lab():
    srv = serve(port=0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()

def ids():
    return {
        "alice": Identity("alice", {"Authorization": "Bearer alice-token"}, "user", "1"),
        "bob": Identity("bob", {"Authorization": "Bearer bob-token"}, "user", "2"),
        "admin": Identity("admin", {"Authorization": "Bearer admin-token"}, "admin"),
        "anon": Identity("anon", {}, "anon"),
    }

def test_vulnerable_bola_found(lab):
    s = Scanner(HttpClient(lab, delay=0), ids())
    f = s.scan([Endpoint("GET", "/api/users/{id}", "bola", owner_id="1")])
    assert len(f) == 1 and f[0].identity == "bob" and f[0].confidence >= 80

def test_fixed_bola_clean(lab):
    s = Scanner(HttpClient(lab, delay=0), ids())
    assert s.scan([Endpoint("GET", "/api/fixed/users/{id}", "bola", owner_id="1")]) == []

def test_vulnerable_bfla_found(lab):
    s = Scanner(HttpClient(lab, delay=0), ids())
    f = s.scan([Endpoint("GET", "/api/admin/users", "bfla")])
    assert any(x.identity == "bob" for x in f)
    assert not any(x.identity == "anon" for x in f)

def test_fixed_bfla_clean(lab):
    s = Scanner(HttpClient(lab, delay=0), ids())
    assert s.scan([Endpoint("GET", "/api/fixed/admin/users", "bfla")]) == []

def test_safe_mode_skips_delete(lab):
    s = Scanner(HttpClient(lab, delay=0), ids(), safe_mode=True)
    assert s.scan([Endpoint("DELETE", "/api/users/{id}", "bola", owner_id="1")]) == []
    assert s.skipped

def test_scope_blocks_private_and_out_of_scope():
    with pytest.raises(ScopeError):
        enforce_scope("http://127.0.0.1:8765", ["127.0.0.1"], allow_private=False)
    with pytest.raises(ScopeError):
        enforce_scope("https://evil.example", ["example.com"])
    enforce_scope("https://example.com", ["example.com"])

def test_redaction():
    out = redact("Authorization: Bearer abc123 email a@b.com token=xyz")
    assert "abc123" not in out and "a@b.com" not in out

def test_env_secret_resolution(monkeypatch):
    monkeypatch.setenv("ALICE_TOKEN", "Bearer secret")
    got = identities_from({"identities": {"alice": {"headers": {"Authorization": "env:ALICE_TOKEN"}}}})
    assert got["alice"].headers["Authorization"] == "Bearer secret"

def test_evidence_blocked_is_zero():
    score, _ = evidence_score(Response(200, '{"email":"a@b.c"}'), Response(403, "forbidden"))
    assert score == 0

def test_similarity_volatile_ignored():
    a = Response(200, '{"id":1,"csrf":"aaa"}'); b = Response(200, '{"id":1,"csrf":"bbb"}')
    assert similarity(a, b) > 0.8

def test_openapi_import(tmp_path):
    p = tmp_path / "api.json"
    p.write_text(json.dumps({"paths": {"/api/users/{userId}": {"get": {}},
                                        "/api/admin/users": {"get": {}}}}))
    eps = from_openapi(p)
    assert {e.path for e in eps} == {"/api/users/{id}", "/api/admin/users"}
    assert [e for e in eps if "admin" in e.path][0].kind == "bfla"

def test_har_import_no_headers(tmp_path):
    p = tmp_path / "x.har"
    p.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "https://example.com/api/users/42",
                     "headers": [{"name": "Cookie", "value": "secret"}]}}]}}))
    eps = from_har(p)
    assert eps[0].path == "/api/users/{id}" and eps[0].owner_id == "42"
    assert eps[0].headers == {}

def test_burp_import(tmp_path):
    p = tmp_path / "x.xml"
    p.write_text("<items><item><url>https://example.com/api/orders/9</url>"
                 "<method>GET</method></item></items>")
    eps = from_burp_xml(p)
    assert eps[0].path == "/api/orders/{id}"

def test_reports(tmp_path, lab):
    s = Scanner(HttpClient(lab, delay=0), ids())
    f = s.scan([Endpoint("GET", "/api/users/{id}", "bola", owner_id="1")])
    for name in ("r.json", "r.html", "r.sarif"):
        out = tmp_path / name
        write_report(f, {"target": lab}, str(out))
        assert out.stat().st_size > 50
    data = json.loads((tmp_path / "r.json").read_text())
    assert "alice@example.test" not in json.dumps(data)  # redacted snippet
    sarif = json.loads((tmp_path / "r.sarif").read_text())
    assert sarif["runs"][0]["results"]

def test_config_endpoints():
    eps = endpoints_from({"endpoints": [{"method": "get", "path": "/x/{id}", "owner_id": 5}]})
    assert eps[0].method == "GET" and eps[0].owner_id == "5"
