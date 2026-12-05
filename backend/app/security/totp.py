"""A9: TOTP (RFC 6238) — Google Authenticator bilan mos: HMAC-SHA1, 30 soniya, 6 raqam.
Kutubxonasiz, o'z kodimizda amalga oshirilgan."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import struct
import time
from urllib.parse import quote, urlencode

STEP = 30
DIGITS = 6


def base32_encode(data: bytes) -> str:
    return base64.b32encode(data).decode().rstrip("=")


def base32_decode(s: str) -> bytes:
    clean = re.sub(r"\s+", "", s.upper()).rstrip("=")
    return base64.b32decode(clean + "=" * (-len(clean) % 8))


def generate_secret() -> str:
    """160 bitli tasodifiy sir (RFC 4226 tavsiyasi)."""
    return base32_encode(os.urandom(20))


def hotp(key: bytes, counter: int, digits: int = DIGITS) -> str:
    """HOTP (RFC 4226): HMAC-SHA1(key, counter) -> dynamic truncation -> 6 raqam."""
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack(">I", h[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10**digits).zfill(digits)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP)


def totp(secret_b32: str, now: float | None = None) -> str:
    return hotp(base32_decode(secret_b32), current_step(now))


def verify_totp(secret_b32: str, code, *, now: float | None = None, window: int = 1, last_step: int | None = None) -> int | None:
    """±1 qadam soat farqi qabul qilinadi. Muvaffaqiyatli bo'lsa qadamni qaytaradi.
    last_step — oxirgi qabul qilingan qadam: shu yoki undan oldingi qadam kodi qayta qabul qilinmaydi (replay)."""
    code = str(code or "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    key = base32_decode(secret_b32)
    cur = current_step(now)
    for step in range(cur - window, cur + window + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(hotp(key, step), code):
            return step
    return None


def otpauth_url(secret: str, account: str, issuer: str = "IT Help Desk") -> str:
    label = quote(f"{issuer}:{account}")
    q = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": DIGITS, "period": STEP})
    return f"otpauth://totp/{label}?{q}"


def generate_backup_codes(n: int = 10) -> list[str]:
    """10 ta kod, har biri 10 ta base32 belgi (50 bit), 'XXXXX-XXXXX'."""
    codes = []
    for _ in range(n):
        s = base32_encode(os.urandom(7))[:10]
        codes.append(f"{s[:5]}-{s[5:]}")
    return codes


def normalize_backup_code(c) -> str:
    return re.sub(r"[^A-Z2-7]", "", str(c or "").upper())
