"""Netlify proksi rejimi: backendga faqat Netlify imzolagan so'rovlar qabul qilinadi; mijoz IP'si faqat imzo to'g'ri bo'lsa olinadi."""
from __future__ import annotations

import hashlib
import hmac
import json
import time

from app.security.crypto import b64url
from app.security.proxy import verify_netlify_signature
from conftest import BASE, PASSWORD, U

SECRET = "netlify-test-secret-0123456789abcdef"


def sign(claims: dict | None = None, secret: str = SECRET, alg: str = "HS256") -> str:
    h = b64url(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    c = {"iss": "netlify", "exp": int(time.time()) + 60, "site_url": BASE, "deploy_context": "production", **(claims or {})}
    p = b64url(json.dumps(c).encode())
    s = b64url(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{s}"


def test_imzo_tekshiruvi():
    assert verify_netlify_signature(sign(), SECRET)
    assert not verify_netlify_signature(sign(secret="boshqa-kalit"), SECRET)
    assert not verify_netlify_signature(sign({"iss": "evil"}), SECRET)
    assert not verify_netlify_signature(sign({"exp": int(time.time()) - 3600}), SECRET)
    assert not verify_netlify_signature(sign(alg="none"), SECRET)
    assert not verify_netlify_signature("abc.def", SECRET)
    assert not verify_netlify_signature(None, SECRET)


def test_imzosiz_togridan_togri_murojaat_403(env):
    env.cfg.netlify_proxy_secret = SECRET
    c = env.client()
    r = c.get("/api/auth/me")
    assert r.status_code == 403
    assert c.get("/api/health").status_code == 200  # xosting health-check uchun ochiq


def test_netlify_orqali_ishlaydi_va_ip_olinadi(env):
    env.cfg.netlify_proxy_secret = SECRET
    c = env.client()
    c.tc.headers.update({"x-nf-sign": sign(), "x-forwarded-for": "203.0.113.7, 10.0.0.1"})
    r = c.post("/api/auth/login", {"email": U["user1"], "password": PASSWORD})
    assert r.status_code == 200
    assert c.get("/api/dashboard").status_code == 200
    log = env.db.get("SELECT ip FROM audit_log WHERE event = 'auth.login' ORDER BY id DESC LIMIT 1")
    assert log["ip"] == "203.0.113.7"


def test_imzosiz_soxta_xff_ishonilmaydi(env):
    # Proksi rejimi o'chiq (lokal): X-Forwarded-For e'tiborsiz — IP ni soxtalashtirib bo'lmaydi
    c = env.client()
    c.tc.headers.update({"x-forwarded-for": "1.2.3.4"})
    c.post("/api/auth/login", {"email": U["user1"], "password": "notogri-parol"})
    log = env.db.get("SELECT ip FROM audit_log WHERE event = 'auth.login' ORDER BY id DESC LIMIT 1")
    assert log["ip"] != "1.2.3.4"
