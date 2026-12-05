"""Autentifikatsiya bo'yicha umumiy amallar: foydalanuvchi yaratish, bir martalik tokenlar,
kirishni yakunlash (2FA va sessiya ID ni yangilash bilan)."""
from __future__ import annotations

import re
import time

from .security.crypto import decrypt, encrypt, hmac_sha256, random_token, sha256
from .security.redirect import safe_next
from .security.totp import generate_backup_codes, normalize_backup_code

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def now_ms() -> int:
    return int(time.time() * 1000)


class AuthService:
    def __init__(self, db, cfg, audit):
        self.db = db
        self.cfg = cfg
        self.audit = audit

    def create_user(self, *, email, display_name, password_hash=None, email_verified=False, google_sub=None, roles=("user",)) -> int:
        with self.db.tx():
            n = now_ms()
            cur = self.db.run(
                "INSERT INTO users(email, display_name, password_hash, email_verified, google_sub, created_at, password_changed_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                email.lower(), display_name, password_hash, 1 if email_verified else 0, google_sub, n, n if password_hash else None,
            )
            uid = cur.lastrowid
            for role in roles:
                self.db.run("INSERT INTO user_roles(user_id, role_id, granted_at) SELECT ?, id, ? FROM roles WHERE name = ?", uid, n, role)
            return uid

    def find_by_email(self, email):
        return self.db.get("SELECT * FROM users WHERE email = ?", (email or "").strip().lower())

    def find_by_id(self, uid):
        return self.db.get("SELECT * FROM users WHERE id = ?", uid)

    # ---- Bir martalik tokenlar (A10, email tasdiqlash). Bazada faqat SHA-256 xeshi ----
    def issue_token(self, user_id: int, purpose: str, ttl_s: int) -> str:
        token = random_token(32)
        with self.db.tx():
            # avvalgi ishlatilmagan tokenlar bekor qilinadi — faqat eng oxirgisi amal qiladi
            self.db.run("UPDATE auth_tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL", now_ms(), user_id, purpose)
            self.db.run(
                "INSERT INTO auth_tokens(user_id, purpose, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                user_id, purpose, sha256(token), now_ms() + ttl_s * 1000, now_ms(),
            )
        return token

    def check_token(self, token, purpose: str, *, consume: bool = False):
        if not isinstance(token, str) or not TOKEN_RE.match(token):
            return None
        row = self.db.get("SELECT * FROM auth_tokens WHERE token_hash = ? AND purpose = ?", sha256(token), purpose)
        if not row or row["used_at"] or row["expires_at"] < now_ms():
            return None
        if consume and self.db.run("UPDATE auth_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL", now_ms(), row["id"]).rowcount != 1:
            return None
        return row

    # ---- TOTP siri (shifrlangan) va zaxira kodlar ----
    def encrypt_secret(self, secret: str) -> str:
        return encrypt(self.cfg.app_secret, secret)

    def decrypt_secret(self, enc: str) -> str:
        return decrypt(self.cfg.app_secret, enc)

    def _backup_hash(self, code) -> str:
        return hmac_sha256(self.cfg.app_secret, normalize_backup_code(code))

    def replace_backup_codes(self, user_id: int) -> list[str]:
        codes = generate_backup_codes(10)
        with self.db.tx():
            self.db.run("DELETE FROM backup_codes WHERE user_id = ?", user_id)
            for c in codes:
                self.db.run("INSERT INTO backup_codes(user_id, code_hash) VALUES (?, ?)", user_id, self._backup_hash(c))
        return codes

    def use_backup_code(self, user_id: int, code) -> bool:
        if len(normalize_backup_code(code)) != 10:
            return False
        row = self.db.get("SELECT id FROM backup_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL", user_id, self._backup_hash(code))
        return bool(row) and self.db.run("UPDATE backup_codes SET used_at = ? WHERE id = ? AND used_at IS NULL", now_ms(), row["id"]).rowcount == 1

    def remaining_backup_codes(self, user_id: int) -> int:
        return self.db.get("SELECT COUNT(*) AS n FROM backup_codes WHERE user_id = ? AND used_at IS NULL", user_id)["n"]

    # ---- Kirishni yakunlash ----
    def begin_login(self, request, user: dict, method: str, nxt) -> dict:
        """Birinchi omil muvaffaqiyatli. 2FA yoqilgan bo'lsa — sessiya "yarim autentifikatsiya" holatida (user_id yo'q)."""
        if user["totp_enabled"]:
            request.state.session.regenerate(None, {"pending2fa": {"userId": user["id"], "method": method, "next": safe_next(nxt), "at": now_ms(), "tries": 0}})
            self.audit.log(request, "auth.first_factor", "success", user_id=user["id"], details={"method": method})
            return {"status": "2fa"}
        return self.finish_login(request, user["id"], method, nxt)

    def finish_login(self, request, user_id: int, method: str, nxt, **extra) -> dict:
        """B2: muvaffaqiyatli kirishdan keyin sessiya ID har doim yangilanadi."""
        request.state.session.regenerate(user_id, {"authMethod": method, "authAt": now_ms()})
        self.audit.log(request, "auth.login", "success", user_id=user_id, impersonator_id=None, details={"method": method, **extra})
        return {"status": "ok", "redirect": safe_next(nxt)}
