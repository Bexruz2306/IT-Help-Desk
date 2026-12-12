"""Modul darajasidagi testlar: TOTP (RFC vektorlari), parol, safe_next, redact, kriptografiya, verify_id_token."""
from __future__ import annotations

import asyncio
import re
import time

import pytest

from app.audit import redact
from app.db import Database
from app.security import totp as T
from app.security.crypto import b64url, decrypt, encrypt, sha256_b64url
from app.security.google_oidc import IdTokenError, create_pkce_pair, verify_id_token
from app.security.password import check_password_policy, hash_password, verify_password
from app.security.redirect import safe_next
from app.seed import seed_demo
from conftest import CLIENT_ID, FakeJwks, google_claims, sign_id_token

RFC_KEY = b"12345678901234567890"


class TestTotp:
    def test_rfc4226_vektorlari(self):
        expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        assert [T.hotp(RFC_KEY, i) for i in range(10)] == expected

    def test_rfc6238_vektorlari(self):
        s = T.base32_encode(RFC_KEY)
        assert T.totp(s, 59) == "287082"
        assert T.totp(s, 1111111109) == "081804"
        assert T.totp(s, 1234567890) == "005924"

    def test_oyna_va_replay(self):
        s = T.base32_encode(RFC_KEY)
        now = 1_700_000_000
        step = T.verify_totp(s, T.totp(s, now - 30), now=now)
        assert step
        assert T.verify_totp(s, T.totp(s, now - 30), now=now, last_step=step) is None
        assert T.verify_totp(s, T.totp(s, now - 120), now=now) is None

    def test_base32_va_zaxira_kodlar(self):
        assert T.base32_decode(T.base32_encode(b"salom dunyo!")) == b"salom dunyo!"
        codes = T.generate_backup_codes()
        assert len(set(codes)) == 10 and all(re.fullmatch(r"[A-Z2-7]{5}-[A-Z2-7]{5}", c) for c in codes)


class TestPassword:
    def test_bcrypt_12(self):
        a, b = hash_password("Juda-Kuchli-Parol-1", 12), hash_password("Juda-Kuchli-Parol-1", 12)
        assert a.startswith("$2b$12$") and a != b
        assert verify_password("Juda-Kuchli-Parol-1", a) and not verify_password("juda-kuchli-parol-1", a)
        assert not verify_password("x", None)

    def test_siyosat(self):
        for bad in ["Qisqa-1", "qwertyuiop", "Password2024!", "Toshkent2026", "aaaaaaaaaaaa"]:
            assert check_password_policy(bad), bad
        assert check_password_policy("alisher.valiyev-2026", email="alisher.valiyev@mail.uz")
        assert check_password_policy("Mustahkam-Ot-Yugurdi-7") == []


def test_seed_demo_password_reset_updates_only_on_request():
    db = Database(":memory:")
    ids = seed_demo(db, "Old-Demo-Password-1", 4)
    seed_demo(db, "Ignored-Demo-Password-1", 4)
    unchanged = db.get("SELECT password_hash FROM users WHERE id = ?", ids["admin@helpdesk.local"])
    assert verify_password("Old-Demo-Password-1", unchanged["password_hash"])

    seed_demo(db, "New-Demo-Password-2", 4, reset_existing_passwords=True)

    for user_id in ids.values():
        user = db.get("SELECT password_hash FROM users WHERE id = ?", user_id)
        assert verify_password("New-Demo-Password-2", user["password_hash"])
        assert not verify_password("Old-Demo-Password-1", user["password_hash"])
    db.close()


@pytest.mark.parametrize("inp,out", [
    ("/tickets/5", "/tickets/5"), ("/tickets?view=mine", "/tickets?view=mine"), ("https://evil.com", "/dashboard"),
    ("//evil.com", "/dashboard"), ("/\\evil.com", "/dashboard"), ("/tickets/../../evil", "/dashboard"),
    ("javascript:alert(1)", "/dashboard"), ("/logout", "/dashboard"), ("", "/dashboard"),
])
def test_safe_next(inp, out):
    assert safe_next(inp) == out


def test_redact():
    r = redact({"email": "a@b.uz", "password": "x", "nested": {"refresh_token": "y", "code": "123456", "ok": 1}, "client_secret": "z"})
    assert r == {"email": "a@b.uz", "password": "[REDACTED]", "nested": {"refresh_token": "[REDACTED]", "code": "[REDACTED]", "ok": 1}, "client_secret": "[REDACTED]"}


def test_pkce():
    p = create_pkce_pair()
    assert len(p["verifier"]) == 43 and p["challenge"] == sha256_b64url(p["verifier"]) and p["method"] == "S256"


def test_aes_gcm():
    key = "k" * 64
    enc = encrypt(key, "JBSWY3DPEHPK3PXP")
    assert decrypt(key, enc) == "JBSWY3DPEHPK3PXP"
    v, iv, _ = enc.split(".")
    with pytest.raises(Exception):
        decrypt(key, f"{v}.{iv}.{b64url(b'A' * 32)}")
    with pytest.raises(Exception):
        decrypt("boshqa-kalit" * 6, enc)


def run(coro):
    return asyncio.run(coro)


def verify(token):
    return run(verify_id_token(token, client_id=CLIENT_ID, nonce="n-1", jwks=FakeJwks()))


def test_id_token_yaroqli():
    c = verify(sign_id_token(google_claims(nonce="n-1")))
    assert c["sub"] == "1234567890"


def _bad_sig():
    h, p, s = sign_id_token(google_claims(nonce="n-1")).split(".")
    return f"{h}.{p}.{s[:-4]}AAAA"


BAD = {
    "alg_not_allowed": lambda: sign_id_token(google_claims(nonce="n-1"), header={"alg": "HS256"}),
    "unknown_kid": lambda: sign_id_token(google_claims(nonce="n-1"), header={"kid": "boshqa"}),
    "bad_iss": lambda: sign_id_token(google_claims(nonce="n-1", iss="https://accounts.evil.com")),
    "bad_aud": lambda: sign_id_token(google_claims(nonce="n-1", aud="x", azp="x")),
    "bad_azp": lambda: sign_id_token(google_claims(nonce="n-1", azp="other")),
    "expired": lambda: sign_id_token(google_claims(nonce="n-1", exp=int(time.time()) - 120)),
    "iat_in_future": lambda: sign_id_token(google_claims(nonce="n-1", iat=int(time.time()) + 3600)),
    "bad_nonce": lambda: sign_id_token(google_claims(nonce="n-2")),
    "email_not_verified": lambda: sign_id_token(google_claims(nonce="n-1", email_verified=False)),
    "malformed": lambda: "abc.def",
    "bad_signature": _bad_sig,
}


@pytest.mark.parametrize("reason", list(BAD))
def test_id_token_rad_etiladi(reason):
    with pytest.raises(IdTokenError) as e:
        verify(BAD[reason]())
    assert e.value.reason == reason


class TestMailer:
    def test_smtp_xatosi_sorovga_otmaydi_va_kuttirmaydi(self):
        """A10: SMTP ishlamasa ham send() xato bermaydi va darhol qaytadi — javob vaqti/kodi email mavjudligini oshkor qilmaydi."""
        from types import SimpleNamespace

        from app.mailer import Mailer

        cfg = SimpleNamespace(env="development", smtp_host="127.0.0.1", smtp_port=1, smtp_user="", smtp_pass="",
                              mail_from="test@helpdesk.local", outbox_dir="")
        t0 = time.monotonic()
        Mailer(cfg).send("user@example.com", "Mavzu", "Matn")
        assert time.monotonic() - t0 < 0.5
