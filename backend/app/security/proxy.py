"""Netlify "signed proxy redirect" tekshiruvi.

Frontend Netlify'da, backend boshqa xostingda bo'lganda brauzer faqat Netlify domeniga murojaat qiladi,
Netlify esa /api/* so'rovlarini backendga uzatadi va har biriga `x-nf-sign` sarlavhasini qo'shadi —
NETLIFY_PROXY_SECRET bilan HS256 imzolangan JWS (claims: iss="netlify", exp, site_url, ...).

Backend bu imzoni tekshiradi:
  * imzosiz/noto'g'ri imzoli so'rov (backend URL'iga to'g'ridan-to'g'ri murojaat) — 403;
  * faqat imzo to'g'ri bo'lsa X-Forwarded-For ga ishoniladi (aks holda hujumchi soxta IP yozib
    IP bo'yicha brute-force cheklovini chetlab o'tishi mumkin edi).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time

from .crypto import b64url_decode


def verify_netlify_signature(token: str | None, secret: str, now: float | None = None) -> bool:
    if not token or not secret:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    try:
        header = json.loads(b64url_decode(parts[0]))
        claims = json.loads(b64url_decode(parts[1]))
        sig = b64url_decode(parts[2])
    except (ValueError, TypeError):
        return False
    if not isinstance(header, dict) or header.get("alg") != "HS256" or not isinstance(claims, dict):
        return False
    expected = hmac.new(secret.encode(), f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        return False
    if claims.get("iss") != "netlify":
        return False
    exp = claims.get("exp")
    now = time.time() if now is None else now
    if not isinstance(exp, (int, float)) or exp < now - 30:  # 30 s soat farqiga ruxsat
        return False
    return True


def forwarded_client_ip(headers) -> str | None:
    """Netlify ko'rgan haqiqiy mijoz IP manzili (faqat imzo tekshirilgandan keyin chaqiriladi)."""
    ip = headers.get("x-nf-client-connection-ip")
    if not ip:
        xff = headers.get("x-forwarded-for", "")
        ip = xff.split(",")[0].strip() if xff else None
    return ip[:64] if ip else None
