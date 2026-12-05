"""Xavfsizlik testlari T1–T12 (topshiriqning 4-bo'limi) — faqat o'z tizimimizga nisbatan (xotiradagi baza)."""
from __future__ import annotations

import json
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from app.security.crypto import b64url, sha256_b64url
from conftest import BASE, KID, OTHER_KEY, PASSWORD, U, google_claims, sign_id_token

VALID_TICKET = {"title": "Buzildi! hujum", "description": "gorizontal hujum urinishi", "category": "other", "priority": "low"}


# ---------------- T1 — IDOR ----------------
class TestT1Idor:
    def test_boshqa_foydalanuvchi_tiketi_403_va_audit(self, env):
        c = env.login(U["user2"])
        assert c.get("/api/tickets/1").status_code == 403
        log = env.last_audit("authz.denied")
        assert log["target_id"] == "1" and log["user_id"] == env.ids[U["user2"]]

    def test_ozi_tiketi_200(self, env):
        assert env.login(U["user2"]).get("/api/tickets/3").status_code == 200

    def test_royxatda_faqat_ruxsat_etilganlar(self, env):
        ids = [t["id"] for t in env.login(U["user2"]).get("/api/tickets").json()["tickets"]]
        assert 3 in ids and 1 not in ids

    def test_boshqa_tiketga_izoh_403(self, env):
        assert env.login(U["user2"]).post("/api/tickets/1/comments", {"body": "IDOR urinish"}).status_code == 403


# ---------------- T2 — Vertikal huquq oshirish ----------------
class TestT2Vertical:
    @pytest.mark.parametrize("path", ["/api/admin/users", "/api/admin/users/1", "/api/admin/sessions", "/api/admin/audit", "/api/admin/impersonation-info"])
    def test_admin_get_403(self, env, path):
        assert env.login(U["user1"]).get(path).status_code == 403

    def test_ozini_admin_qilish_403_va_audit(self, env):
        c = env.login(U["user1"])
        r = c.post(f"/api/admin/users/{env.ids[U['user1']]}/roles", {"role": "admin", "action": "grant"})
        assert r.status_code == 403
        log = env.last_audit("authz.denied")
        assert log["result"] == "denied" and "admin:roles:manage" in log["details"]
        assert env.roles_of(U["user1"]) == ["user"]

    def test_texnik_biriktira_olmaydi(self, env):
        c = env.login(U["tech1"])
        assert c.post("/api/tickets/1/assign", {"assigneeId": env.ids[U["tech1"]]}).status_code == 403

    def test_admin_ozi_rolini_ozgartira_olmaydi(self, env):
        c = env.login(U["admin"])
        assert c.post(f"/api/admin/users/{env.ids[U['admin']]}/roles", {"role": "admin", "action": "revoke"}).status_code == 403


# ---------------- T3 — Gorizontal huquq oshirish ----------------
class TestT3Horizontal:
    def test_boshqa_tiketni_tahrirlash_403(self, env):
        assert env.login(U["user2"]).patch("/api/tickets/1", VALID_TICKET).status_code == 403
        assert env.db.get("SELECT title FROM tickets WHERE id = 1")["title"] == "Printer chop etmayapti"

    def test_boshqa_tiketni_bekor_qilish_403(self, env):
        assert env.login(U["user2"]).post("/api/tickets/1/cancel").status_code == 403

    def test_tech2_tech1_tiketini_kora_olmaydi(self, env):
        assert env.login(U["tech2"]).get("/api/tickets/1").status_code == 403

    def test_boshqa_foydalanuvchi_sessiyasi_403(self, env):
        env.login(U["user1"])
        ref = env.db.get("SELECT ref FROM sessions WHERE user_id = ?", env.ids[U["user1"]])["ref"]
        assert env.login(U["user2"]).delete(f"/api/account/sessions/{ref}").status_code == 403
        assert env.db.get("SELECT 1 AS x FROM sessions WHERE ref = ?", ref)


# ---------------- T4 — Mass assignment ----------------
class TestT4MassAssignment:
    def test_profilga_role_admin(self, env):
        c = env.login(U["user1"])
        r = c.patch("/api/account/profile", {"displayName": "Yangi Ism", "role": "admin", "roles": ["admin"], "email": "hacker@evil.com", "is_blocked": 0, "email_verified": 1})
        assert r.status_code == 200
        u = env.db.get("SELECT * FROM users WHERE id = ?", env.ids[U["user1"]])
        assert u["display_name"] == "Yangi Ism" and u["email"] == U["user1"]
        assert env.roles_of(U["user1"]) == ["user"]
        assert c.get("/api/admin/users").status_code == 403
        assert "ignoredFields" in env.last_audit("account.profile_updated")["details"]

    def test_tiket_yaratishda_status_assignee(self, env):
        c = env.login(U["user1"])
        r = c.post("/api/tickets", {"title": "Klaviatura ishlamayapti", "description": "Ba'zi tugmalar bosilmayapti", "category": "hardware",
                                    "priority": "low", "status": "closed", "assignee_id": env.ids[U["tech1"]], "created_by": env.ids[U["user2"]]})
        assert r.status_code == 201
        t = env.db.get("SELECT * FROM tickets WHERE id = ?", r.json()["id"])
        assert t["status"] == "open" and t["assignee_id"] is None and t["created_by"] == env.ids[U["user1"]]


# ---------------- T5 — Brute-force ----------------
class TestT5BruteForce:
    def test_10_xato_parol(self, env):
        c = env.client()
        statuses = [c.post("/api/auth/login", {"email": U["user2"], "password": f"notogri-parol-{i}"}).status_code for i in range(10)]
        assert statuses[:5] == [401] * 5
        assert all(s == 429 for s in statuses[5:]), statuses
        assert c.post("/api/auth/login", {"email": U["user2"], "password": PASSWORD}).status_code == 429
        assert env.last_audit("auth.lockout")

    def test_mavjud_bolmagan_email_ham_bloklanadi(self, env):
        c = env.client()
        for _ in range(5):
            c.post("/api/auth/login", {"email": "yoq@helpdesk.local", "password": "xxxxxxxxxxx"})
        assert c.post("/api/auth/login", {"email": "yoq@helpdesk.local", "password": "xxxxxxxxxxx"}).status_code == 429


# ---------------- T6 — Session fixation ----------------
class TestT6SessionFixation:
    def test_id_ozgaradi_eski_id_ishlamaydi(self, env):
        c = env.client()
        c.get("/api/auth/me")
        before = c.sid
        assert before
        assert c.post("/api/auth/login", {"email": U["user1"], "password": PASSWORD}).status_code == 200
        after = c.sid
        assert after and after != before
        attacker = env.client()
        attacker.tc.cookies.set("hd_sid", before)
        assert attacker.get("/api/dashboard").status_code == 401

    def test_cookie_atributlari(self, env):
        r = env.client().get("/api/auth/me")
        sc = r.headers["set-cookie"]
        assert "HttpOnly" in sc and "SameSite=lax" in sc
        from fastapi import Response

        from app.security.session import Session

        cfg = env.cfg
        old = cfg.cookie_secure
        cfg.cookie_secure = True
        resp = Response()
        s = Session(env.ctx.sessions)
        s.set("x", 1)

        class Req:
            client = None
            headers = {}

        env.ctx.sessions.commit(s, Req(), resp)
        cfg.cookie_secure = old
        assert "Secure" in resp.headers["set-cookie"]


# ---------------- T7 — Logout'dan keyin sessiya ----------------
class TestT7Logout:
    def test_eski_cookie_401(self, env):
        c = env.login(U["user1"])
        sid = c.sid
        assert c.get("/api/tickets").status_code == 200
        assert c.post("/api/auth/logout").status_code == 200
        replay = env.client()
        replay.tc.cookies.set("hd_sid", sid)
        r = replay.get("/api/tickets")
        assert r.status_code == 401 and r.json()["error"] == "unauthenticated"

    def test_barcha_qurilmalardan_chiqish(self, env):
        d1, d2 = env.login(U["tech1"]), env.login(U["tech1"])
        assert d2.get("/api/dashboard").status_code == 200
        d1.post("/api/account/sessions/revoke-all")
        assert d2.get("/api/dashboard").status_code == 401
        assert env.db.get("SELECT COUNT(*) n FROM sessions WHERE user_id = ?", env.ids[U["tech1"]])["n"] == 0

    def test_idle_muddat(self, env):
        c = env.login(U["user2"])
        env.db.run("UPDATE sessions SET last_seen = ? WHERE user_id = ?", int(time.time() * 1000) - env.cfg.session_idle_s * 1000 - 1000, env.ids[U["user2"]])
        r = c.get("/api/dashboard")
        assert r.status_code == 401 and r.json()["expired"] is True

    def test_absolyut_muddat(self, env):
        c = env.login(U["user2"])
        env.db.run("UPDATE sessions SET absolute_expires = ? WHERE user_id = ?", int(time.time() * 1000) - 1, env.ids[U["user2"]])
        assert c.get("/api/dashboard").status_code == 401


# ---------------- T8 — OAuth state ----------------
def start_google(c):
    r = c.get("/api/auth/google")
    assert r.status_code == 303
    u = urlsplit(r.headers["location"])
    return u, {k: v[0] for k, v in parse_qs(u.query).items()}


class TestT8OAuthState:
    def test_auth_sorovi_parametrlari(self, env):
        u, q = start_google(env.client())
        assert f"{u.scheme}://{u.netloc}{u.path}" == "https://accounts.google.com/o/oauth2/v2/auth"
        assert q["response_type"] == "code" and q["scope"] == "openid email profile"
        assert q["code_challenge_method"] == "S256"
        for k in ("code_challenge", "state", "nonce"):
            assert len(q[k]) == 43

    def test_statesiz_callback(self, env):
        c = env.client()
        start_google(c)
        env.google["last_exchange"] = None
        r = c.get("/api/auth/google/callback?code=abc")
        assert r.status_code == 303 and "error=state_mismatch" in r.headers["location"]
        assert env.google["last_exchange"] is None
        assert "state_mismatch" in env.last_audit("auth.google")["details"]

    def test_boshqa_state(self, env):
        c = env.client()
        start_google(c)
        r = c.get("/api/auth/google/callback?code=abc&state=boshqa-state-qiymati")
        assert "state_mismatch" in r.headers["location"]
        assert c.get("/api/auth/me").json()["user"] is None

    def test_hujumchi_state_i(self, env):
        _, aq = start_google(env.client())
        victim = env.client()
        start_google(victim)
        r = victim.get(f"/api/auth/google/callback?code=attacker-code&state={aq['state']}")
        assert "state_mismatch" in r.headers["location"]

    def test_togri_oqim_va_state_bir_martalik(self, env):
        c = env.client()
        _, q = start_google(c)
        env.google["next_id_token"] = sign_id_token(google_claims(nonce=q["nonce"], sub="g-111", email="yangi.google@gmail.com"))
        r = c.get(f"/api/auth/google/callback?code=good-code&state={q['state']}")
        assert r.status_code == 303 and r.headers["location"] == "/dashboard"
        assert sha256_b64url(env.google["last_exchange"]["code_verifier"]) == q["code_challenge"]
        assert c.get("/api/dashboard").status_code == 200
        replay = c.get(f"/api/auth/google/callback?code=good-code&state={q['state']}")
        assert "state_mismatch" in replay.headers["location"]


# ---------------- T9 — Soxta id_token ----------------
def _tampered(nonce):
    h, _, s = sign_id_token(google_claims(nonce=nonce)).split(".")
    return f"{h}.{b64url(json.dumps(google_claims(nonce=nonce, email='admin@helpdesk.local')).encode())}.{s}"


def _alg_none(nonce):
    h = b64url(json.dumps({"alg": "none", "kid": KID}).encode())
    return f"{h}.{b64url(json.dumps(google_claims(nonce=nonce)).encode())}."


FORGED = {
    "imzosi_buzilgan": _tampered,
    "boshqa_kalit": lambda n: sign_id_token(google_claims(nonce=n), key=OTHER_KEY),
    "aud_boshqa": lambda n: sign_id_token(google_claims(nonce=n, aud="other.apps.googleusercontent.com", azp="other.apps.googleusercontent.com")),
    "iss_boshqa": lambda n: sign_id_token(google_claims(nonce=n, iss="https://evil.example.com")),
    "exp_otgan": lambda n: sign_id_token(google_claims(nonce=n, exp=int(time.time()) - 3600)),
    "nonce_mos_emas": lambda n: sign_id_token(google_claims(nonce="eski-nonce")),
    "email_verified_false": lambda n: sign_id_token(google_claims(nonce=n, email_verified=False)),
    "alg_none": _alg_none,
}


@pytest.mark.parametrize("name", list(FORGED))
def test_t9_soxta_id_token_rad_etiladi(env, name):
    c = env.client()
    _, q = start_google(c)
    env.google["next_id_token"] = FORGED[name](q["nonce"])
    r = c.get(f"/api/auth/google/callback?code=c&state={q['state']}")
    assert r.status_code == 303 and "error=id_token" in r.headers["location"]
    assert c.get("/api/dashboard").status_code == 401


# ---------------- T10 — Open redirect ----------------
@pytest.mark.parametrize("nxt", ["https://evil.com", "//evil.com", "/\\evil.com", "http:evil.com", "javascript:alert(1)", "/%2F%2Fevil.com", " https://evil.com", "/login"])
def test_t10_open_redirect(env, nxt):
    r = env.client().post("/api/auth/login", {"email": U["user1"], "password": PASSWORD, "next": nxt})
    assert r.json()["redirect"] == "/dashboard"


def test_t10_ichki_manzil_qabul(env):
    r = env.client().post("/api/auth/login", {"email": U["user1"], "password": PASSWORD, "next": "/tickets/1"})
    assert r.json()["redirect"] == "/tickets/1"


def test_t10_redirect_uri_sorovdan_olinmaydi(env):
    _, q = start_google_with(env, "?redirect_uri=https://evil.com/cb")
    assert q["redirect_uri"] == env.cfg.google_redirect_uri


def start_google_with(env, qs):
    r = env.client().get(f"/api/auth/google{qs}")
    u = urlsplit(r.headers["location"])
    return u, {k: v[0] for k, v in parse_qs(u.query).items()}


# ---------------- T11 — CSRF ----------------
class TestT11Csrf:
    def test_tokensiz_rol_ozgartirish(self, env):
        c = env.login(U["admin"])
        r = c.post(f"/api/admin/users/{env.ids[U['user1']]}/roles", {"role": "admin", "action": "grant"}, csrf=False)
        assert r.status_code == 403 and r.json()["error"] == "csrf"
        assert env.last_audit("csrf.rejected")

    def test_boshqa_origin(self, env):
        c = env.login(U["admin"])
        r = c.post(f"/api/admin/users/{env.ids[U['user1']]}/roles", {"role": "admin", "action": "grant"}, headers={"Origin": "https://evil.example"})
        assert r.status_code == 403

    def test_notogri_va_togri_token(self, env):
        c = env.login(U["admin"])
        bad = c.post(f"/api/admin/users/{env.ids[U['user1']]}/roles", {"role": "technician", "action": "grant"}, headers={"X-CSRF-Token": "x" * 43})
        assert bad.status_code == 403
        good = c.post(f"/api/admin/users/{env.ids[U['user1']]}/roles", {"role": "technician", "action": "grant"})
        assert good.status_code == 200 and env.last_audit("admin.role_granted")

    def test_login_ham_himoyalangan(self, env):
        assert env.client().post("/api/auth/login", {"email": U["user1"], "password": PASSWORD}, csrf=False).status_code == 403


# ---------------- T12 — Variant qoidasini chetlab o'tish ----------------
class TestT12Abac:
    def test_tech2_tech1_tiketini_yopa_olmaydi(self, env):
        r = env.login(U["tech2"]).post("/api/tickets/1/close", {"resolution": "yopdim"})
        assert r.status_code == 403
        assert "abac_not_assignee" in env.last_audit("authz.denied")["details"]
        assert env.db.get("SELECT status FROM tickets WHERE id = 1")["status"] == "open"

    def test_katta_texnik_ham_biriktirilmaganni_yopa_olmaydi(self, env):
        assert env.login(U["senior"]).post("/api/tickets/1/close", {"resolution": "x-yechim"}).status_code == 403

    def test_assignee_id_qoshib_aylanib_otish(self, env):
        r = env.login(U["tech2"]).post("/api/tickets/1/close", {"resolution": "yechim", "assignee_id": env.ids[U["tech2"]], "assigneeId": env.ids[U["tech2"]]})
        assert r.status_code == 403

    def test_biriktirilmaganni_hech_kim_yopa_olmaydi(self, env):
        assert env.login(U["tech1"]).post("/api/tickets/3/close", {"resolution": "yechim"}).status_code == 403

    def test_ijobiy_holat(self, env):
        assert env.login(U["tech1"]).post("/api/tickets/1/close", {"resolution": "Qog'oz olib tashlandi"}).status_code == 200
        t = env.db.get("SELECT * FROM tickets WHERE id = 1")
        assert t["status"] == "closed" and t["closed_by"] == env.ids[U["tech1"]]

    def test_qayta_biriktirilgandan_keyin(self, env):
        assert env.login(U["senior"]).post("/api/tickets/4/assign", {"assigneeId": env.ids[U["tech2"]]}).status_code == 200
        assert env.login(U["tech1"]).post("/api/tickets/4/close", {"resolution": "yechim"}).status_code == 403

    def test_oddiy_foydalanuvchiga_biriktirib_bolmaydi(self, env):
        assert env.login(U["senior"]).post("/api/tickets/3/assign", {"assigneeId": env.ids[U["user1"]]}).status_code == 403


class TestT12Impersonation:
    def impersonate(self, admin, uid, **kw):
        return admin.post(f"/api/admin/users/{uid}/impersonate", {"reason": "Tiket #2 muammosini tekshirish", "password": PASSWORD, **kw})

    def test_toliq_oqim(self, env):
        admin = env.login(U["admin"])
        assert self.impersonate(admin, env.ids[U["user1"]]).status_code == 200
        start = env.last_audit("impersonation.start")
        assert start["user_id"] == env.ids[U["user1"]] and start["impersonator_id"] == env.ids[U["admin"]]

        me = admin.get("/api/auth/me").json()
        assert me["user"]["email"] == U["user1"] and me["impersonator"]["email"] == U["admin"]  # banner uchun
        assert admin.get("/api/admin/users").status_code == 403  # admin huquqlari ishlamaydi
        assert admin.post("/api/tickets/2/comments", {"body": "Admin tekshiruvi"}).status_code == 201
        c = env.last_audit("ticket.commented")
        assert c["user_id"] == env.ids[U["user1"]] and c["impersonator_id"] == env.ids[U["admin"]]
        assert env.db.get("SELECT impersonator_id FROM ticket_comments ORDER BY id DESC LIMIT 1")["impersonator_id"] == env.ids[U["admin"]]
        # Xavfsizlik sozlamalari taqiqlangan
        assert admin.post("/api/account/password", {"currentPassword": PASSWORD, "password": "Yangi-Parol-2026!", "password2": "Yangi-Parol-2026!"}).status_code == 403
        assert admin.post("/api/account/2fa/setup").status_code == 403
        # Tugatish
        assert admin.post("/api/impersonation/stop").status_code == 200
        assert admin.get("/api/admin/users").status_code == 200
        end = env.last_audit("impersonation.end")
        assert end["user_id"] == env.ids[U["user1"]] and end["impersonator_id"] == env.ids[U["admin"]]

    def test_parolsiz_boshlanmaydi(self, env):
        admin = env.login(U["admin"])
        assert self.impersonate(admin, env.ids[U["user1"]], password="notogri-parol").status_code == 401
        assert admin.get("/api/auth/me").json()["impersonator"] is None

    def test_boshqa_admin_nomidan_taqiqlangan(self, env):
        admin = env.login(U["admin"])
        env.db.run("INSERT INTO user_roles(user_id, role_id, granted_at) SELECT ?, id, 0 FROM roles WHERE name = 'admin'", env.ids[U["senior"]])
        assert self.impersonate(admin, env.ids[U["senior"]]).status_code == 403

    def test_oddiy_foydalanuvchi_boshlay_olmaydi(self, env):
        assert self.impersonate(env.login(U["user1"]), env.ids[U["user2"]]).status_code == 403

    def test_30_daqiqadan_keyin_tugaydi(self, env):
        admin = env.login(U["admin"])
        self.impersonate(admin, env.ids[U["user2"]])
        row = env.db.get("SELECT id_hash, data FROM sessions WHERE data LIKE '%impersonation%' ORDER BY created_at DESC LIMIT 1")
        data = json.loads(row["data"])
        data["impersonation"]["startedAt"] -= env.cfg.impersonation_max_s * 1000 + 1000
        env.db.run("UPDATE sessions SET data = ? WHERE id_hash = ?", json.dumps(data), row["id_hash"])
        assert admin.get("/api/auth/me").json()["impersonator"] is None
        assert "timeout" in env.last_audit("impersonation.end")["details"]
