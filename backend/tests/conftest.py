"""Test yordamchilari: xotiradagi baza, demo foydalanuvchilar, soxta Google (o'z RSA kalitimiz bilan JWKS + token endpoint)."""
from __future__ import annotations

import json
import secrets
import time
import warnings

import pytest

warnings.filterwarnings("ignore", category=DeprecationWarning)

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import build_config  # noqa: E402
from app.db import Database  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security.crypto import b64url  # noqa: E402
from app.seed import seed_demo  # noqa: E402

PASSWORD = "Demo-Parol-2026!"
CLIENT_ID = "test-client.apps.googleusercontent.com"
BASE = "http://testserver"
KID = "test-kid-1"
U = {
    "admin": "admin@helpdesk.local", "senior": "senior@helpdesk.local", "tech1": "tech1@helpdesk.local",
    "tech2": "tech2@helpdesk.local", "user1": "user1@helpdesk.local", "user2": "user2@helpdesk.local",
}
# Seed tiketlari: #1 user1->tech1, #2 user1->tech2 (in_progress), #3 user2 biriktirilmagan, #4 user2->tech1

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_pub = PRIVATE_KEY.public_key().public_numbers()
JWK = {"kty": "RSA", "kid": KID, "alg": "RS256", "use": "sig",
       "n": b64url(_pub.n.to_bytes((_pub.n.bit_length() + 7) // 8, "big")), "e": b64url(_pub.e.to_bytes(3, "big"))}


class FakeJwks:
    async def get_key(self, kid):
        return JWK if kid == KID else None


def sign_id_token(claims: dict, key=PRIVATE_KEY, header: dict | None = None) -> str:
    h = b64url(json.dumps({"alg": "RS256", "kid": KID, "typ": "JWT", **(header or {})}).encode())
    p = b64url(json.dumps(claims).encode())
    sig = key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{b64url(sig)}"


def google_claims(**over) -> dict:
    now = int(time.time())
    return {"iss": "https://accounts.google.com", "aud": CLIENT_ID, "azp": CLIENT_ID, "sub": "1234567890",
            "email": "newuser@gmail.com", "email_verified": True, "name": "Google Foydalanuvchi",
            "iat": now, "exp": now + 3600, "nonce": "set-me", **over}


class Env:
    def __init__(self):
        self.cfg = build_config(
            env="test", base_url=BASE, cookie_secure=False, db_file=":memory:", app_secret=secrets.token_hex(32),
            google_client_id=CLIENT_ID, google_client_secret="test-secret",
            google_redirect_uri=f"{BASE}/api/auth/google/callback",
        )
        self.db = Database(":memory:")
        self.ids = seed_demo(self.db, PASSWORD, 4)  # testda tezlik uchun cost=4; ilova o'zi 12 ishlatadi
        self.google = {"next_id_token": None, "last_exchange": None}

        async def exchange_code(**kw):
            self.google["last_exchange"] = kw
            return {"access_token": "ya29.test", "id_token": self.google["next_id_token"]}

        self.app = create_app(self.cfg, self.db, {"exchange_code": exchange_code, "jwks": FakeJwks()})
        self.ctx = self.app.state.ctx

    def client(self) -> "Api":
        return Api(TestClient(self.app, base_url=BASE, follow_redirects=False))

    def login(self, email: str, password: str = PASSWORD) -> "Api":
        c = self.client()
        r = c.post("/api/auth/login", {"email": email, "password": password})
        assert r.status_code == 200, (email, r.status_code, r.text)
        return c

    def last_audit(self, event: str):
        return self.db.get("SELECT * FROM audit_log WHERE event = ? ORDER BY id DESC LIMIT 1", event)

    def roles_of(self, email: str) -> list[str]:
        return [r["name"] for r in self.db.all(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ? ORDER BY r.id", self.ids[email])]


class Api:
    """TestClient o'rami: holatni o'zgartiruvchi so'rovlarga CSRF tokenni (React ilovasi kabi) avtomatik qo'shadi."""

    def __init__(self, tc: TestClient):
        self.tc = tc

    def csrf(self) -> str:
        return self.tc.get("/api/auth/me").json()["csrf"]

    def get(self, path, **kw):
        return self.tc.get(path, **kw)

    def _unsafe(self, method, path, json=None, headers=None, csrf=True):
        h = {"Origin": BASE, **(headers or {})}
        if csrf:
            h.setdefault("X-CSRF-Token", self.csrf())
        return self.tc.request(method, path, json=json if json is not None else {}, headers=h)

    def post(self, path, json=None, **kw):
        return self._unsafe("POST", path, json, **kw)

    def patch(self, path, json=None, **kw):
        return self._unsafe("PATCH", path, json, **kw)

    def delete(self, path, **kw):
        return self._unsafe("DELETE", path, None, **kw)

    @property
    def sid(self):
        return self.tc.cookies.get("hd_sid")


@pytest.fixture
def env() -> Env:
    return Env()
