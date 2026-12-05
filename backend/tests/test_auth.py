"""A1–A3, A7, A9, A10, D1–D2 bo'yicha integratsion testlar."""
from __future__ import annotations

import re
import time

import pytest

from app.security.totp import totp
from conftest import PASSWORD, U, google_claims, sign_id_token
from test_security import start_google


def token_from_mail(env) -> str:
    return re.search(r"token=([A-Za-z0-9_-]+)", env.ctx.mailer.sent[-1]["text"]).group(1)


def register(env, **data):
    c = env.client()
    return c, c.post("/api/auth/register", data)


class TestRegistration:
    @pytest.mark.parametrize("pw", ["Qisqa1!", "password123", "Qwertyuiop", "1234567890", "Password2024!"])
    def test_kuchsiz_parollar_rad(self, env, pw):
        _, r = register(env, email="a@b.uz", displayName="Ali Valiyev", password=pw, password2=pw)
        assert r.status_code == 400

    def test_bcrypt_12_va_email_tasdiqlash(self, env):
        pw = "Juda-Kuchli-Parol-77"
        _, r = register(env, email="yangi@helpdesk.local", displayName="Yangi Xodim", password=pw, password2=pw)
        assert r.status_code == 200
        u = env.db.get("SELECT * FROM users WHERE email = 'yangi@helpdesk.local'")
        assert re.match(r"^\$2[aby]\$12\$", u["password_hash"]) and pw not in u["password_hash"]
        assert u["email_verified"] == 0

        c = env.client()
        assert c.post("/api/auth/login", {"email": "yangi@helpdesk.local", "password": pw}).status_code == 403
        assert c.post("/api/auth/verify-email", {"token": token_from_mail(env)}).status_code == 200
        assert c.post("/api/auth/login", {"email": "yangi@helpdesk.local", "password": pw}).status_code == 200
        assert [r["name"] for r in env.db.all("SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ?", u["id"])] == ["user"]

    def test_mavjud_email_bir_xil_javob(self, env):
        pw = "Boshqa-Kuchli-Parol-88"
        _, r1 = register(env, email=U["user1"], displayName="Kimdir Boshqa", password=pw, password2=pw)
        _, r2 = register(env, email="yangi2@helpdesk.local", displayName="Kimdir Boshqa", password=pw, password2=pw)
        assert r1.status_code == r2.status_code == 200 and r1.json() == r2.json()


class TestTotp:
    def enable(self, env):
        c = env.login(U["tech2"])
        secret = c.post("/api/account/2fa/setup").json()["secret"]
        r = c.post("/api/account/2fa/enable", {"code": totp(secret)})
        assert r.status_code == 200
        return c, secret, r.json()["codes"]

    def first_factor(self, env):
        c = env.client()
        r = c.post("/api/auth/login", {"email": U["tech2"], "password": PASSWORD})
        assert r.json() == {"status": "2fa"}
        return c

    def test_yoqish(self, env):
        _, secret, codes = self.enable(env)
        assert len(codes) == 10
        u = env.db.get("SELECT * FROM users WHERE email = ?", U["tech2"])
        assert u["totp_enabled"] == 1 and secret not in u["totp_secret_enc"]
        assert env.db.get("SELECT COUNT(*) n FROM backup_codes WHERE user_id = ?", u["id"])["n"] == 10

    def test_totpsiz_kirish_yoq(self, env):
        _, secret, _ = self.enable(env)
        c = self.first_factor(env)
        assert c.get("/api/dashboard").status_code == 401
        # replay'ga qarshi: yoqishda ishlatilgan kod qayta ishlamaydi -> keyingi qadam kodi
        assert c.post("/api/auth/login/2fa", {"code": totp(secret, time.time() + 30)}).status_code == 200
        assert c.get("/api/dashboard").status_code == 200

    def test_zaxira_kod_bir_marta(self, env):
        _, _, codes = self.enable(env)
        assert self.first_factor(env).post("/api/auth/login/2fa", {"code": codes[0]}).status_code == 200
        assert self.first_factor(env).post("/api/auth/login/2fa", {"code": codes[0]}).status_code == 401

    def test_5_xato_kod_bloklaydi(self, env):
        self.enable(env)
        c = self.first_factor(env)
        statuses = [c.post("/api/auth/login/2fa", {"code": "000000"}).status_code for _ in range(5)]
        assert statuses[-1] == 429
        assert c.post("/api/auth/login", {"email": U["tech2"], "password": PASSWORD}).status_code == 429


class TestPasswordReset:
    def test_oshkor_qilmaydi(self, env):
        r1 = env.client().post("/api/auth/forgot-password", {"email": U["user1"]})
        r2 = env.client().post("/api/auth/forgot-password", {"email": "mavjud-emas@helpdesk.local"})
        assert r1.status_code == r2.status_code and r1.json() == r2.json()

    def test_bir_martalik_va_sessiyalar_bekor(self, env):
        victim = env.login(U["user2"])
        env.client().post("/api/auth/forgot-password", {"email": U["user2"]})
        token = token_from_mail(env)
        assert env.db.get("SELECT COUNT(*) n FROM auth_tokens WHERE token_hash = ?", token)["n"] == 0  # faqat xesh
        c = env.client()
        assert c.post("/api/auth/reset-password/check", {"token": token}).status_code == 200
        pw = "Yangi-Mustahkam-Parol-9"
        assert c.post("/api/auth/reset-password", {"token": token, "password": pw, "password2": pw}).status_code == 200
        assert victim.get("/api/dashboard").status_code == 401
        assert c.post("/api/auth/reset-password/check", {"token": token}).status_code == 400
        env.login(U["user2"], pw)

    def test_15_daqiqadan_keyin_yaroqsiz(self, env):
        env.client().post("/api/auth/forgot-password", {"email": U["user1"]})
        token = token_from_mail(env)
        env.db.run("UPDATE auth_tokens SET expires_at = ? WHERE purpose = 'reset' AND used_at IS NULL", int(time.time() * 1000) - 1)
        assert env.client().post("/api/auth/reset-password/check", {"token": token}).status_code == 400


def google_login(env, c, **claims):
    _, q = start_google(c)
    env.google["next_id_token"] = sign_id_token(google_claims(nonce=q["nonce"], **claims))
    return c.get(f"/api/auth/google/callback?code=c&state={q['state']}")


class TestAccountLinking:
    def test_tasdiqlangan_akkaunt_parol_soraladi(self, env):
        c = env.client()
        r = google_login(env, c, sub="g-user1", email=U["user1"])
        assert r.headers["location"] == "/link-google"
        assert c.get("/api/dashboard").status_code == 401
        assert env.db.get("SELECT google_sub FROM users WHERE email = ?", U["user1"])["google_sub"] is None
        assert c.get("/api/auth/google/link").json()["email"] == U["user1"]
        assert c.post("/api/auth/google/link", {"password": "notogri-parol"}).status_code == 401
        assert c.post("/api/auth/google/link", {"password": PASSWORD}).status_code == 200
        assert env.db.get("SELECT google_sub FROM users WHERE email = ?", U["user1"])["google_sub"] == "g-user1"
        assert google_login(env, env.client(), sub="g-user1", email=U["user1"]).headers["location"] == "/dashboard"

    def test_email_verified_false(self, env):
        r = google_login(env, env.client(), sub="g-user2", email=U["user2"], email_verified=False)
        assert "error=id_token" in r.headers["location"]
        assert env.db.get("SELECT google_sub FROM users WHERE email = ?", U["user2"])["google_sub"] is None

    def test_pre_account_takeover(self, env):
        pw = "Hujumchi-Paroli-2026"
        register(env, email="qurbon@gmail.com", displayName="Hujumchi", password=pw, password2=pw)
        r = google_login(env, env.client(), sub="g-qurbon", email="qurbon@gmail.com")
        assert r.headers["location"] == "/dashboard"
        u = env.db.get("SELECT * FROM users WHERE email = 'qurbon@gmail.com'")
        assert u["password_hash"] is None and u["google_sub"] == "g-qurbon"
        assert env.client().post("/api/auth/login", {"email": "qurbon@gmail.com", "password": pw}).status_code == 401

    def test_yangi_google_foydalanuvchi(self, env):
        google_login(env, env.client(), sub="g-new", email="brand.new@gmail.com")
        u = env.db.get("SELECT * FROM users WHERE email = 'brand.new@gmail.com'")
        assert u["email_verified"] == 1 and u["password_hash"] is None


class TestAudit:
    def test_maxfiy_malumot_yoq_va_zanjir(self, env):
        env.client().post("/api/auth/login", {"email": U["user1"], "password": "MaxfiyParol-XYZ-123"})
        env.login(U["user1"])
        dump = str(env.db.all("SELECT * FROM audit_log"))
        assert "MaxfiyParol-XYZ-123" not in dump and PASSWORD not in dump
        fail = env.db.get("SELECT * FROM audit_log WHERE event = 'auth.login' AND result = 'failure'")
        assert fail["ts"] and fail["ip"]
        assert env.ctx.audit.verify_chain() == {"ok": True, "brokenAt": None}

    def test_trigger_taqiqlaydi(self, env):
        env.login(U["user1"])
        with pytest.raises(Exception, match="faqat qo'shish"):
            env.db.run("UPDATE audit_log SET result = 'success'")
        with pytest.raises(Exception, match="faqat qo'shish"):
            env.db.run("DELETE FROM audit_log")

    def test_zanjir_buzilishni_aniqlaydi(self, env):
        env.client().post("/api/auth/login", {"email": U["user1"], "password": "notogri-parol"})
        env.db.exec("DROP TRIGGER audit_no_update")
        env.db.run("UPDATE audit_log SET result = 'success' WHERE id = (SELECT MIN(id) FROM audit_log WHERE result = 'failure')")
        assert env.ctx.audit.verify_chain()["ok"] is False
