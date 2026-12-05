"""T10: open redirect'ga qarshi. "next" faqat ilova ichidagi, oq ro'yxatdagi nisbiy yo'l bo'lishi mumkin.
Tashqi manzillar (https://evil.com), protokolga nisbiy (//evil.com), backslash (/\\evil.com),
javascript: va boshqarish belgilari rad etiladi — o'rniga standart sahifa qaytariladi."""
from __future__ import annotations

import posixpath
import re
from urllib.parse import urlsplit

ALLOWED_PREFIXES = ("/tickets", "/account", "/admin", "/dashboard")
DEFAULT = "/dashboard"


def safe_next(nxt, fallback: str = DEFAULT) -> str:
    if not isinstance(nxt, str) or not nxt or len(nxt) > 300:
        return fallback
    if not nxt.startswith("/") or nxt.startswith("//") or nxt.startswith("/\\"):
        return fallback
    if re.search(r"[\\\x00-\x1f\x7f]", nxt):
        return fallback
    parts = urlsplit(nxt)
    if parts.scheme or parts.netloc:
        return fallback
    path = posixpath.normpath(parts.path)
    if not any(path == p or path.startswith(p + "/") for p in ALLOWED_PREFIXES):
        return fallback
    return path + (f"?{parts.query}" if parts.query else "")
