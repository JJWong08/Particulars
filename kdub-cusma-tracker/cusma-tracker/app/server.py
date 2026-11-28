"""Review-first web UI. No JS build step: server-rendered Jinja2 + forms.

Authentication (config.json -> server.auth, on by default to meet the event's
published-site requirement): login form with an HMAC-signed, HttpOnly,
SameSite=Lax session cookie. Cross-origin POSTs are rejected (CSRF), no route
trusts the Referer header for redirects (fixed in-app targets), and
double-submitted actions do not write phantom audit rows.

Every status-changing action is audited. The word "qualified" is never
rendered anywhere - this UI is evidence tooling, not decision software.
"""
from __future__ import annotations

<<<<<<< HEAD
import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from urllib.parse import quote, urlparse

from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
=======
import io
import json
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import APP_NAME, DISCLAIMER
from .config import PROJECT_ROOT, load_config
from .db import audit, connect, kv_get, kv_set, now, usd_cad_rate
from .calc import run_calc
from .export import build_dossier, write_dossier_csv
from .reconcile import reconcile

BASE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE / "templates"))
templates.env.filters["filename"] = lambda path: str(path or "").replace("\\", "/").rsplit("/", 1)[-1]

COOKIE_NAME = "tracker_session"
SESSION_TTL = 12 * 3600


def back_to_review(request, fallback):
    source = urlsplit(request.headers.get("referer", ""))
    origin = urlsplit(str(request.base_url))
    if ((source.scheme, source.netloc) == (origin.scheme, origin.netloc)
            and source.path.startswith("/") and not source.path.startswith("//")
            and "\\" not in source.path):
        return RedirectResponse(source.path + ("?" + source.query if source.query else ""), 303)
    return RedirectResponse(fallback, 303)


def create_app(cfg=None, *, public_demo=None):
    cfg = cfg or load_config()
    rules = json.loads((PROJECT_ROOT / "rules.json").read_text(encoding="utf-8"))
    app = FastAPI(title=APP_NAME, docs_url="/api/docs")
    app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")

    auth_cfg = (cfg.server or {}).get("auth", {}) or {}
    auth_enabled = bool(auth_cfg.get("enabled", True))
    users = {str(u.get("username")): str(u.get("password"))
             for u in auth_cfg.get("users", []) if u.get("username")}

    secret_path = Path(cfg.db_path).parent / ".session_secret"
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_path.exists():
        secret = secret_path.read_bytes()
    else:
        secret = secrets.token_bytes(32)
        secret_path.write_bytes(secret)

    def conn():
        return connect(cfg.db_path)

    def _sign(payload: str) -> str:
        return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def make_token(username: str) -> str:
        payload = f"{int(time.time()) + SESSION_TTL}|{username}"
        return f"{payload}|{_sign(payload)}"

    def read_token(token: str | None) -> str | None:
        if not token:
            return None
        try:
            payload, sig = token.rsplit("|", 1)
            if not hmac.compare_digest(_sign(payload), sig):
                return None
            exp_str, username = payload.split("|", 1)
            if int(exp_str) < time.time():
                return None
            return username
        except Exception:
            return None

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if path == "/login" or path.startswith("/static") or path == "/favicon.ico":
            return await call_next(request)
        if auth_enabled:
            user = read_token(request.cookies.get(COOKIE_NAME))
            if not user:
                nxt = quote(path + ("?" + request.url.query if request.url.query else ""))
                return RedirectResponse(f"/login?next={nxt}", status_code=303)
        if request.method == "POST":
            origin = request.headers.get("origin")
            if origin:
                origin_netloc = urlparse(origin).netloc
                host = request.headers.get("host", "")
                if origin_netloc and origin_netloc != host:
                    return HTMLResponse("Cross-origin POST rejected.", status_code=403)
        return await call_next(request)

    def base_ctx(request: Request) -> dict:
        c = conn()
        review = {"proposed": 0, "approved": 0, "rejected": 0}
        for r in c.execute("SELECT status, COUNT(*) AS n FROM claims GROUP BY status"):
            if r["status"] in review:
                review[r["status"]] = r["n"]
        open_flags = c.execute(
            "SELECT COUNT(*) AS n FROM flags WHERE status = 'open'").fetchone()["n"]
        c.close()
<<<<<<< HEAD
        return {"request": request, "app_name": APP_NAME, "disclaimer": DISCLAIMER,
                "product_line": cfg.product_line, "review": review,
                "open_flags": open_flags, "auth_enabled": auth_enabled,
                "username": read_token(request.cookies.get(COOKIE_NAME)) if auth_enabled else None}

    # ----------------------------- auth -----------------------------
    @app.get("/login")
    def login_form(request: Request, next: str = "/", error: str = ""):
        if not auth_enabled:
            return RedirectResponse("/", 303)
        nxt = next if next.startswith("/") and not next.startswith("//") else "/"
        return templates.TemplateResponse(request, "login.html",
                                           {"request": request, "next": nxt, "error": error,
                                            "app_name": APP_NAME, "disclaimer": DISCLAIMER,
                                            "product_line": cfg.product_line})

    @app.post("/login")
    def login_submit(username: str = Form(...), password: str = Form(...),
                     next: str = Form("/")):
        ok = username in users and hmac.compare_digest(password, users.get(username, ""))
        c = conn()
        if ok:
            audit(c, username, "login", "session", username, None, {"ok": True})
        else:
            audit(c, "anonymous", "login_failed", "session", str(username)[:40],
                  None, {"ok": False})
        c.commit()
        c.close()
        if not ok:
            return RedirectResponse("/login?error=1", status_code=303)
        nxt = next if next.startswith("/") and not next.startswith("//") else "/"
        resp = RedirectResponse(nxt, status_code=303)
        resp.set_cookie(COOKIE_NAME, make_token(username), max_age=SESSION_TTL,
                        httponly=True, samesite="lax")
        return resp

    @app.get("/logout")
    def logout():
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE_NAME)
        return resp
=======
        return {"request": request, "app_name": APP_NAME, "disclaimer": DISCLAIMER, "public_demo": public_demo,
                "sample_vault": bool(cfg.vault_paths) and all(
                    Path(p).name == "mock_vault_FAKE_DATA" for p in cfg.vault_paths),
                "product_line": cfg.product_line, "review": review, "open_flags": open_flags}
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3

    # ----------------------------- overview -----------------------------
    @app.get("/")
    def overview(request: Request):
        ctx = base_ctx(request)
        c = conn()
        inputs = []
<<<<<<< HEAD
        for row in c.execute("SELECT id, component_item, description, qty_per, uom,"
                              " std_cost, ext_std_cost, currency, vendor_code,"
                              " origin_country, status FROM inputs ORDER BY id"):
            ev = json.loads(c.execute(
                "SELECT evidence_json FROM inputs WHERE id = ?", (row["id"],)
            ).fetchone()["evidence_json"] or "[]")
=======
        for row in c.execute(
                "SELECT i.*, s.name AS supplier_name FROM inputs i LEFT JOIN suppliers s"
                " ON i.supplier_id=s.id WHERE i.product_line=? ORDER BY i.id", (cfg.product_line,)):
            ev = json.loads(row["evidence_json"] or "[]")
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3
            nflags = c.execute(
                "SELECT COUNT(*) AS n FROM flags WHERE subject_ref = ? AND status = 'open'",
                (row["component_item"],)).fetchone()["n"]
            inputs.append(dict(row, evidence_count=sum(bool(e.get("doc_id")) for e in ev), open_flags=nflags,
                               status=row["status"] or "unknown"))
        shot_row = c.execute(
            "SELECT snapshot_json FROM rvc_runs ORDER BY id DESC LIMIT 1").fetchone()
        snapshot = json.loads(shot_row["snapshot_json"]) if shot_row else None
        demands = [dict(r) for r in c.execute(
            "SELECT c.*, d.path AS dpath FROM active_claims c JOIN docs d ON d.id = c.doc_id"
            " WHERE c.predicate IN ('demand_cusma','demand_dpp')")]
        high_flags = [dict(r) for r in c.execute(
            "SELECT * FROM flags WHERE status = 'open' AND severity IN ('high','medium')"
            " ORDER BY CASE severity WHEN 'high' THEN 0 ELSE 1 END, id LIMIT 3")]
        document_count = c.execute("SELECT COUNT(*) AS n FROM docs").fetchone()["n"]
        c.close()
        origins = dict.fromkeys(("verified", "declared", "conflict", "unknown"), 0)
        for item in inputs:
            origins[item["status"]] += 1
        description = rules.get("product_lines", {}).get(cfg.product_line, {}).get("description", "")
        display_name = description.split(" (")[0].title().replace(" Assy", " assembly")
        ctx.update({"inputs": inputs, "snapshot": snapshot, "demands": demands,
                    "high_flags": high_flags, "origin_counts": origins,
                    "document_count": document_count, "product_name": display_name})
        return templates.TemplateResponse(request, "overview.html", ctx)

    # ----------------------------- input detail -----------------------------
    @app.get("/input/{component}")
    def input_detail(request: Request, component: str):
        ctx = base_ctx(request)
        c = conn()
        row = c.execute("SELECT * FROM inputs WHERE component_item = ?",
                        (component,)).fetchone()
        if not row:
            c.close()
<<<<<<< HEAD
            return templates.TemplateResponse(request, "missing.html",
                                              {**ctx, "what": component})
        evidence = json.loads(row["evidence_json"] or "[]")
        claims = []
        for e in evidence:
            ev = dict(e)
            if e.get("claim_id"):
                cl = c.execute("SELECT * FROM claims WHERE id = ?",
                               (e["claim_id"],)).fetchone()
                if cl:
                    ev["claim"] = dict(cl)
            claims.append(ev)
=======
            return templates.TemplateResponse(request, "missing.html", {**ctx, "what": component}, status_code=404)
        evidence = json.loads(row["evidence_json"] or "[]")
        evidence.sort(key=lambda e: (bool(e.get("historical")), e.get("claims_status") == "rejected",
                                     e["type"] not in ("origin", "mill")))
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3
        flags = [dict(r) for r in c.execute(
            "SELECT * FROM flags WHERE subject_ref = ? ORDER BY id", (component,))]
        hs = [dict(r) for r in c.execute(
            "SELECT * FROM hs_suggestions WHERE subject_ref = ?", (component,))]
        c.close()
        ctx.update({"input": dict(row), "evidence": evidence, "flags": flags, "hs": hs})
        return templates.TemplateResponse(request, "input_detail.html", ctx)

    # ----------------------------- review actions -----------------------------
    @app.post("/claim/{claim_id}/{action}")
    def claim_action(claim_id: int, action: str):
        if action not in ("approve", "reject", "repropose"):
            return RedirectResponse("/", 303)
<<<<<<< HEAD
        target = "/"
        c = conn()
        row = c.execute("SELECT * FROM claims WHERE id = ?", (claim_id,)).fetchone()
        if row:
            new_status = {"approve": "approved", "reject": "rejected",
                          "repropose": "proposed"}[action]
            if row["status"] != new_status:
                c.execute("UPDATE claims SET status = ?, reviewed_at = ?, reviewed_by = ?"
                          " WHERE id = ?", (new_status, now(), "web-ui", claim_id))
                audit(c, "web-ui", f"claim:{new_status}", "claim", str(claim_id),
                      before={"status": row["status"]}, after={"status": new_status})
                c.commit()
            if row["subject_type"] == "doc":
                target = f"/doc/{row['doc_id']}"
            elif row["subject_type"] == "input":
                target = f"/input/{row['subject_ref']}"
        c.close()
        return RedirectResponse(target, status_code=303)
=======
        new_status = {"approve": "approved", "reject": "rejected", "repropose": "proposed"}[action]
        with closing(conn()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT status FROM claims WHERE id = ?", (claim_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Claim not found")
            if row["status"] != new_status:
                c.execute("UPDATE claims SET status=?, reviewed_at=?, reviewed_by='web-ui' WHERE id=?",
                          (new_status, now(), claim_id))
                audit(c, "web-ui", f"claim:{new_status}", "claim", str(claim_id),
                      before={"status": row["status"]}, after={"status": new_status}, commit=False)
                reconcile(c, cfg, rules, actor="web-ui", commit=False)
                run_calc(c, cfg, rules, actor="web-ui", commit=False)
        return back_to_review(request, "/")
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3

    @app.post("/hs/{hs_id}/{action}")
    def hs_action(hs_id: int, action: str):
        if action not in ("confirm", "reject", "repropose"):
            return RedirectResponse("/", 303)
<<<<<<< HEAD
        target = "/"
        c = conn()
        row = c.execute("SELECT * FROM hs_suggestions WHERE id = ?", (hs_id,)).fetchone()
        if row:
            new_status = {"confirm": "confirmed", "reject": "rejected",
                          "repropose": "proposed"}[action]
            if row["status"] != new_status:
                c.execute("UPDATE hs_suggestions SET status = ?, reviewed_at = ?,"
                          " reviewed_by = ? WHERE id = ?",
                          (new_status, now(), "web-ui", hs_id))
                audit(c, "web-ui", f"hs:{new_status}", "hs_suggestion", str(hs_id),
                      before={"status": row["status"]}, after={"status": new_status})
                c.commit()
            target = f"/input/{row['subject_ref']}"
        c.close()
        return RedirectResponse(target, status_code=303)
=======
        new_status = {"confirm": "confirmed", "reject": "rejected", "repropose": "proposed"}[action]
        with closing(conn()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT status FROM hs_suggestions WHERE id=?", (hs_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Classification suggestion not found")
            if row["status"] != new_status:
                c.execute("UPDATE hs_suggestions SET status=?, reviewed_at=?, reviewed_by='web-ui'"
                          " WHERE id=?", (new_status, now(), hs_id))
                audit(c, "web-ui", f"hs:{new_status}", "hs_suggestion", str(hs_id),
                      before={"status": row["status"]}, after={"status": new_status}, commit=False)
        return back_to_review(request, "/")
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3

    @app.post("/flag/{flag_id}/{action}")
    def flag_action(flag_id: int, action: str):
        if action not in ("acknowledge", "resolve", "reopen"):
            return RedirectResponse("/flags", 303)
<<<<<<< HEAD
        c = conn()
        row = c.execute("SELECT * FROM flags WHERE id = ?", (flag_id,)).fetchone()
        if row:
            new_status = {"acknowledge": "acknowledged",
                          "resolve": "resolved", "reopen": "open"}[action]
            if row["status"] != new_status:
                c.execute("UPDATE flags SET status = ?, resolved_at = ? WHERE id = ?",
                          (new_status, now() if new_status != "open" else None, flag_id))
                audit(c, "web-ui", f"flag:{new_status}", "flag", str(flag_id),
                      before={"status": row["status"]}, after={"status": new_status})
                c.commit()
        c.close()
        return RedirectResponse("/flags", status_code=303)
=======
        new_status = {"acknowledge": "acknowledged", "resolve": "resolved", "reopen": "open"}[action]
        with closing(conn()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT status FROM flags WHERE id=?", (flag_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Flag not found")
            if row["status"] != new_status:
                c.execute("UPDATE flags SET status=?, resolved_at=? WHERE id=?",
                          (new_status, now() if new_status != "open" else None, flag_id))
                audit(c, "web-ui", f"flag:{new_status}", "flag", str(flag_id),
                      before={"status": row["status"]}, after={"status": new_status}, commit=False)
                run_calc(c, cfg, rules, actor="web-ui", commit=False)
        return back_to_review(request, "/flags")
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3

    # ----------------------------- worksheet -----------------------------
    @app.get("/worksheet")
    def worksheet(request: Request):
        ctx = base_ctx(request)
        c = conn()
        row = c.execute("SELECT snapshot_json FROM rvc_runs ORDER BY id DESC LIMIT 1").fetchone()
<<<<<<< HEAD
        snapshot = None
        if not row:
            snapshot = run_calc(c, cfg, rules, actor="web-ui")
        else:
            snapshot = json.loads(row["snapshot_json"])
        fx_stored = kv_get(c, "fx_usd_cad")
        needs_rebuild = (fx_stored is not None and
                         snapshot.get("fx", {}).get("usd_cad") != float(fx_stored))
        if needs_rebuild:
=======
        snapshot = json.loads(row["snapshot_json"]) if row else None
        rate, _ = usd_cad_rate(c, cfg.fx)
        if snapshot is None or snapshot.get("fx", {}).get("usd_cad") != rate:
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3
            snapshot = run_calc(c, cfg, rules, actor="web-ui")
        product_hs = c.execute("SELECT * FROM hs_suggestions WHERE subject_ref=?", (cfg.product_line,)).fetchall()
        c.close()
<<<<<<< HEAD
        ctx.update({"snapshot": snapshot})
        return templates.TemplateResponse(request, "worksheet.html", ctx)

    @app.post("/worksheet/fx")
    def set_fx(rate: float = Form(...)):
        c = conn()
        before = kv_get(c, "fx_usd_cad")
        kv_set(c, "fx_usd_cad", f"{rate}")
        audit(c, "web-ui", "fx:set", "product_line", cfg.product_line,
              before={"USD_CAD": before}, after={"USD_CAD": rate,
                                                "note": "human-recorded decision"})
        run_calc(c, cfg, rules, actor="web-ui")
        c.close()
        return RedirectResponse("/worksheet", status_code=303)
=======
        ctx.update({"snapshot": snapshot, "product_hs": product_hs})
        return templates.TemplateResponse(request, "worksheet.html", ctx)

    @app.post("/worksheet/fx")
    def set_fx(request: Request, rate: float = Form(..., gt=0, allow_inf_nan=False)):
        with closing(conn()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            before = kv_get(c, "fx_usd_cad")
            kv_set(c, "fx_usd_cad", f"{rate}", commit=False)
            audit(c, "web-ui", "fx:set", "product_line", cfg.product_line,
                  before={"USD_CAD": before}, after={"USD_CAD": rate}, commit=False)
            reconcile(c, cfg, rules, actor="web-ui", commit=False)
            run_calc(c, cfg, rules, actor="web-ui", commit=False)
        return RedirectResponse("/worksheet", 303)
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3

    # ----------------------------- flags board -----------------------------
    @app.get("/flags")
    def flags_board(request: Request, status: str = "open"):
        ctx = base_ctx(request)
        c = conn()
        if status == "all":
            q = ("SELECT * FROM flags ORDER BY CASE severity WHEN 'high' THEN 0"
                 " WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, id")
            params = ()
        else:
            q = ("SELECT * FROM flags WHERE status = ?"
                 " ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1"
                 " WHEN 'low' THEN 2 ELSE 3 END, id")
            params = (status,)
        rows = [dict(r) for r in c.execute(q, params)]
        for r in rows:
            if r["evidence_doc_id"]:
                d = c.execute("SELECT path FROM docs WHERE id = ?",
                              (r["evidence_doc_id"],)).fetchone()
                r["evidence_path"] = d["path"] if d else None
        c.close()
        ctx.update({"flags": rows})
        return templates.TemplateResponse(request, "flags.html", ctx)

    # ----------------------------- document browser -----------------------------
    @app.get("/docs")
    def docs_list(request: Request):
        ctx = base_ctx(request)
        c = conn()
        rows = []
        for d in c.execute(
                "SELECT id, path, kind, language, pages, size_bytes, duplicate_of, sha256,"
                " CASE WHEN meta_json LIKE '%\"sensitive\": true%' THEN 1 ELSE 0 END AS sensitive"
                " FROM docs ORDER BY id"):
            nclaims = c.execute("SELECT COUNT(*) AS n FROM claims WHERE doc_id = ?",
                                (d["id"],)).fetchone()["n"]
<<<<<<< HEAD
            dup = None
            if d["duplicate_of"]:
                dup = c.execute("SELECT path FROM docs WHERE id = ?",
                                (d["duplicate_of"],)).fetchone()
            rows.append(dict(d, nclaims=nclaims, dup_path=dup["path"] if dup else None))
=======
            dup = c.execute("SELECT path FROM docs WHERE id = ?",
                             (d["duplicate_of"],)).fetchone() if d["duplicate_of"] else None
            rows.append(dict(d, nclaims=nclaims, sensitive=json.loads(d["meta_json"] or "{}").get("sensitive", False),
                             dup_path=dup["path"] if dup else None))
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3
        c.close()
        ctx.update({"docs": rows})
        return templates.TemplateResponse(request, "docs.html", ctx)

    @app.get("/doc/{doc_id}")
    def doc_view(request: Request, doc_id: int, claim: int | None = None):
        ctx = base_ctx(request)
        c = conn()
        d = c.execute("SELECT * FROM docs WHERE id = ?", (doc_id,)).fetchone()
        if not d:
            c.close()
            return templates.TemplateResponse(request, "missing.html",
                                              {**ctx, "what": f"doc {doc_id}"}, status_code=404)
        meta = json.loads(d["meta_json"] or "{}")
        pages = meta.get("pages") or []
        sensitive = bool(meta.get("sensitive"))
<<<<<<< HEAD
        cl = c.execute("SELECT * FROM claims WHERE id = ?",
                       (claim,)).fetchone() if claim else None
=======
        cl = c.execute("SELECT * FROM claims WHERE id=? AND doc_id=?", (claim, doc_id)).fetchone() if claim else None
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3
        citing = [dict(r) for r in c.execute(
            "SELECT * FROM claims WHERE doc_id = ? ORDER BY id", (doc_id,))]
        c.close()

        import html as _html
        rendered = []
        for i, text in enumerate(pages, start=1):
            safe = _html.escape(text)
            if cl and cl["page"] == i and cl["quote"]:
                q = _html.escape(cl["quote"])
                idx = safe.find(q)
                if idx >= 0:
                    safe = (safe[:idx] +
                            f'<mark id="c{cl["id"]}" class="hl">' + q + f'</mark>' +
                            safe[idx + len(q):])
            rendered.append(safe)

        ctx.update({"doc": dict(d), "pages": rendered, "sensitive": sensitive,
                    "citing_claims": citing, "focus_claim": dict(cl) if cl else None})
        return templates.TemplateResponse(request, "doc.html", ctx)

    # ----------------------------- export -----------------------------
    @app.get("/export")
    def export_now(request: Request):
<<<<<<< HEAD
        ctx = base_ctx(request)
        c = conn()
        try:
            files = export_dossier(c)
        finally:
            c.close()
        ctx.update({"files": files})
        return templates.TemplateResponse(request, "export.html", ctx)

    @app.get("/export/latest/{ext}")
    def export_latest(ext: str):
        c = conn()
        try:
            files = export_dossier(c)
        finally:
            c.close()
        path = files["json"] if ext == "json" else files["csv"]
        return FileResponse(path, filename=Path(path).name)

    @app.post("/pipeline/rebuild")
    def rebuild():
        c = conn()
        try:
            reconcile(c, cfg, rules, actor="web-ui")
            run_calc(c, cfg, rules, actor="web-ui")
        finally:
            c.close()
        return RedirectResponse("/", status_code=303)
=======
        return templates.TemplateResponse(request, "export.html", base_ctx(request))

    @app.get("/export/latest/{ext}")
    def export_latest(ext: str):
        if ext not in ("json", "csv"):
            raise HTTPException(404, "Unknown dossier format")
        with closing(conn()) as c:
            c.execute("BEGIN")
            dossier = build_dossier(c, rules)
        if ext == "json":
            content, media = json.dumps(dossier, indent=2, ensure_ascii=False), "application/json"
        else:
            stream = io.StringIO(newline="")
            write_dossier_csv(dossier, stream)
            content, media = stream.getvalue(), "text/csv"
        return Response(content, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="particulars-dossier.{ext}"'})

    @app.post("/pipeline/rebuild")
    def rebuild(request: Request):
        with closing(conn()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            reconcile(c, cfg, rules, actor="web-ui", commit=False)
            run_calc(c, cfg, rules, actor="web-ui", commit=False)
        return RedirectResponse("/", 303)
>>>>>>> 454959944bba06626bf51b33d2301f7b948199a3

    return app
