"""A2: parol bcrypt (cost = 12) bilan xeshlanadi, har bir xeshda tasodifiy salt.
A3: parol siyosati — kamida 10 belgi va keng tarqalgan parollar ro'yxatiga qarshi tekshiruv."""
from __future__ import annotations

import re
import secrets
from functools import lru_cache
from pathlib import Path

import bcrypt

COMMON = {
    line.strip().lower()
    for line in Path(__file__).with_name("common-passwords.txt").read_text(encoding="utf-8-sig").splitlines()
    if line.strip() and not line.startswith("#")
}


def hash_password(plain: str, cost: int = 12) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt(rounds=cost)).decode()


@lru_cache(maxsize=1)
def _dummy_hash() -> bytes:
    # Mavjud bo'lmagan foydalanuvchi uchun ham bcrypt bajariladi — javob vaqti orqali
    # email mavjudligini aniqlab bo'lmaydi.
    return bcrypt.hashpw(secrets.token_hex(16).encode(), bcrypt.gensalt(rounds=12))


def verify_password(plain, hashed: str | None) -> bool:
    if not isinstance(plain, str):
        plain = ""
    data = plain.encode()[:72]
    ok = bcrypt.checkpw(data, hashed.encode() if hashed else _dummy_hash())
    return ok and bool(hashed)


def check_password_policy(password, *, email: str = "", display_name: str = "", min_length: int = 10, max_bytes: int = 72) -> list[str]:
    """Xatolar ro'yxatini qaytaradi (bo'sh = parol yaroqli)."""
    errors: list[str] = []
    if not isinstance(password, str) or len(password) < min_length:
        return [f"Parol kamida {min_length} belgidan iborat bo'lishi kerak"]
    if len(password.encode()) > max_bytes:
        errors.append(f"Parol {max_bytes} baytdan oshmasligi kerak")

    lower = password.lower()
    stripped = re.sub(r"[\d\W_]+$", "", lower)  # "password2024!" -> "password"
    base = re.sub(r"[\d\W_]+", "", lower)
    if lower in COMMON or stripped in COMMON or (len(base) >= 4 and base in COMMON and len(base) + 4 >= len(lower)):
        errors.append("Bu parol keng tarqalgan parollar ro'yxatida bor — boshqasini tanlang")
    if len(set(password)) == 1:
        errors.append("Parol bir xil belgilardan iborat bo'lmasligi kerak")

    local = email.split("@")[0].lower()
    if len(local) >= 4 and local in lower:
        errors.append("Parolda email nomi bo'lmasligi kerak")
    name = re.sub(r"\s+", "", display_name.lower())
    if len(name) >= 4 and name in re.sub(r"\s+", "", lower):
        errors.append("Parolda ismingiz bo'lmasligi kerak")
    return errors
