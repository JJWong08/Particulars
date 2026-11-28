"""Auth + CSRF behaviour tests for the review UI (requires httpx)."""
from __future__ import annotations

import json
import re

import pytest

from app.config import PROJECT_ROOT, Config
from app.db import connect
from app.extract import extract_all
from app.ingest import ingest
from app.reconcile import reconcile
from app.server import create_app
from tests.fixtures import build_vault

fastapi_testclient = pytest.importorskip("fastapi.testclient")
pytest.importorskip("httpx")

RULES = json.loads((PROJECT_ROOT / "rules.json").read_text(encoding="utf-8"))


@pytest.fixture()
def client(tmp_path):
    vault = build_vault(tmp_path / "vault")
    cfg = Config(vault_paths=[vault], db_path=tmp_path / "ui.db")
    conn = connect(cfg.db_path)
    ingest(conn, cfg.vault_paths)
    extract_all(conn, cfg)
    reconcile(conn, cfg, RULES)
    conn.commit()
    app = create_app(cfg)
    tc = fastapi_testclient.TestClient(app)
    yield tc, cfg
    conn.close()


def _login(tc):
    r = tc.post("/login", data={"username": "demo", "password": "demo"},
                follow_redirects=False)
    assert r.status_code == 303


def test_unauthenticated_requests_redirect_to_login(client):
    tc, _ = client
    r = tc.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login")
    # the login page itself is public
    r = tc.get("/login", follow_redirects=False)
    assert r.status_code == 200


def test_bad_credentials_do_not_authenticate(client):
    tc, _ = client
    r = tc.post("/login", data={"username": "demo", "password": "wrong"},
                follow_redirects=False)
    assert r.status_code == 303
    assert "error=1" in r.headers["location"]
    r = tc.get("/", follow_redirects=False)
    assert r.status_code == 303


def test_login_then_pages_render(client):
    tc, _ = client
    _login(tc)
    for path in ("/", "/worksheet", "/flags", "/docs", "/export"):
        r = tc.get(path, follow_redirects=False)
        assert r.status_code == 200, path
    # overview must show evidence, not just the shell
    assert b"PC-ISOPAD-40A" in tc.get("/").content


def test_cross_origin_post_rejected(client):
    tc, _ = client
    _login(tc)
    r = tc.post("/worksheet/fx", data={"rate": "1.37"},
                headers={"Origin": "https://evil.example"}, follow_redirects=False)
    assert r.status_code == 403
    # same POST with no Origin header (same-site browser form) is allowed
    r = tc.post("/worksheet/fx", data={"rate": "1.37"}, follow_redirects=False)
    assert r.status_code == 303


def test_next_redirect_cannot_leave_the_app(client):
    tc, _ = client
    r = tc.post("/login", data={"username": "demo", "password": "demo",
                                "next": "https://evil.example"},
                follow_redirects=False)
    assert r.status_code == 303
    assert not r.headers["location"].startswith("https://")
    assert not r.headers["location"].startswith("//")


def test_logout_invalidates_session(client):
    tc, _ = client
    _login(tc)
    tc.get("/logout", follow_redirects=False)
    r = tc.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login")


def test_double_submit_does_not_duplicate_audit(client):
    tc, cfg = client
    _login(tc)
    page = tc.get("/input/PC-ISOPAD-40A").text
    m = re.search(r'/claim/(\d+)/approve', page)
    assert m, "approve buttons expected on the input detail page"
    claim_id = m.group(1)
    tc.post(f"/claim/{claim_id}/approve", follow_redirects=False)
    tc.post(f"/claim/{claim_id}/approve", follow_redirects=False)
    c = connect(cfg.db_path)
    n = c.execute(
        "SELECT COUNT(*) AS n FROM audit_log WHERE action='claim:approved'"
        " AND entity_id = ?", (claim_id,)).fetchone()["n"]
    c.close()
    assert n == 1, "double-submit must not write phantom audit rows"
