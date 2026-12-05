"""Kriptografik yordamchilar."""
from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def random_token(nbytes: int = 32) -> str:
    """Kriptografik tasodifiy token (base64url, 32 bayt = 256 bit)."""
    return secrets.token_urlsafe(nbytes)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def sha256_b64url(s: str) -> str:
    return b64url(hashlib.sha256(s.encode()).digest())


def hmac_sha256(key: str, msg: str) -> str:
    return _hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


def safe_equal(a, b) -> bool:
    """Vaqt bo'yicha barqaror solishtirish (timing attack'ga qarshi)."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return _hmac.compare_digest(a.encode(), b.encode())


def _key(app_secret: str, label: str) -> bytes:
    return hashlib.sha256(f"{label}:{app_secret}".encode()).digest()


def encrypt(app_secret: str, plaintext: str) -> str:
    """AES-256-GCM: TOTP sirini bazada shifrlangan holda saqlash uchun."""
    iv = os.urandom(12)
    ct = AESGCM(_key(app_secret, "totp")).encrypt(iv, plaintext.encode(), None)
    return f"v1.{b64url(iv)}.{b64url(ct)}"


def decrypt(app_secret: str, payload: str) -> str:
    v, iv, ct = payload.split(".")
    if v != "v1":
        raise ValueError("Noma'lum shifr formati")
    return AESGCM(_key(app_secret, "totp")).decrypt(b64url_decode(iv), b64url_decode(ct), None).decode()
