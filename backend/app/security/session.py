"""B1–B4: server tomonidagi sessiyalar (o'z kodimizda).
 B1  cookie: HttpOnly, Secure, SameSite=None, Path=/
 B2  muvaffaqiyatli kirishdan keyin regenerate() — yangi ID (session fixation'ga qarshi)
 B3  harakatsizlik (idle) va absolyut muddat bo'yicha tugash
 B4  logout serverda sessiya yozuvini o'chiradi; destroy_all_for_user() — barcha qurilmalardan chiqish
Bazada sessiya ID ning o'zi emas, SHA-256 xeshi saqlanadi: baza sizib chiqsa ham cookie tiklanmaydi."""
from __future__ import annotations

import json
import re
import time

from .crypto import random_token, sha256

SID_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def now_ms() -> int:
    return int(time.time() * 1000)


class Session:
    def __init__(self, store: "SessionStore", sid: str | None = None, row: dict | None = None):
        self.store = store
        self.id = sid
        self.user_id = row["user_id"] if row else None
        self.ref = row["ref"] if row else None
        self.created_at = row["created_at"] if row else None
        self.data: dict = json.loads(row["data"]) if row else {}
        self.persisted = bool(row)
        self.dirty = False
        self.cookie_changed = False
        self.destroyed = False

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value) -> None:
        self.data[key] = value
        self.dirty = True
        if self.destroyed:  # bekor qilingan sessiya o'rniga yangi anonim sessiya
            self.destroyed = False
            self.id = None

    def unset(self, key) -> None:
        if key in self.data:
            del self.data[key]
            self.dirty = True

    def regenerate(self, user_id: int | None = None, data: dict | None = None) -> None:
        """Eski sessiyani o'chiradi va yangi ID bilan yangi sessiya ochadi (B2)."""
        if self.persisted and self.id:
            self.store.delete_by_id(self.id)
        self.id = random_token(32)
        self.ref = random_token(9)
        self.user_id = user_id
        self.created_at = now_ms()
        self.data = dict(data or {})
        self.persisted = False
        self.dirty = True
        self.cookie_changed = True
        self.destroyed = False

    def destroy(self) -> None:
        """Logout: serverdagi yozuv o'chiriladi va cookie tozalanadi (B4)."""
        if self.persisted and self.id:
            self.store.delete_by_id(self.id)
        self.id = None
        self.user_id = None
        self.data = {}
        self.persisted = False
        self.dirty = False
        self.destroyed = True
        self.cookie_changed = True


class SessionStore:
    def __init__(self, db, cfg, audit):
        self.db = db
        self.cfg = cfg
        self.audit = audit

    # ---- boshqaruv ----
    def delete_by_id(self, sid: str) -> None:
        self.db.run("DELETE FROM sessions WHERE id_hash = ?", sha256(sid))

    def delete_by_ref(self, ref: str) -> int:
        return self.db.run("DELETE FROM sessions WHERE ref = ?", ref).rowcount

    def destroy_all_for_user(self, user_id: int, except_id: str | None = None) -> int:
        if except_id:
            return self.db.run("DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?", user_id, sha256(except_id)).rowcount
        return self.db.run("DELETE FROM sessions WHERE user_id = ?", user_id).rowcount

    def list_for_user(self, user_id: int) -> list[dict]:
        return self.db.all(
            "SELECT ref, created_at, last_seen, absolute_expires, ip, user_agent FROM sessions WHERE user_id = ? ORDER BY last_seen DESC",
            user_id,
        )

    def list_all(self) -> list[dict]:
        return self.db.all(
            "SELECT s.ref, s.user_id, u.email, s.created_at, s.last_seen, s.absolute_expires, s.ip, s.user_agent, s.data "
            "FROM sessions s JOIN users u ON u.id = s.user_id ORDER BY s.last_seen DESC"
        )

    def purge_expired(self) -> int:
        n = now_ms()
        return self.db.run(
            "DELETE FROM sessions WHERE last_seen < ? OR absolute_expires < ?", n - self.cfg.session_idle_s * 1000, n
        ).rowcount

    # ---- so'rov sikli ----
    def load(self, request) -> Session:
        request.state.session_expired = False
        raw = request.cookies.get(self.cfg.cookie_name)
        sess = Session(self)
        if not raw:
            return sess
        row = self.db.get("SELECT * FROM sessions WHERE id_hash = ?", sha256(raw)) if SID_RE.match(raw) else None
        if not row:
            # Noma'lum/bekor qilingan ID — cookie tozalanadi (T7)
            sess.cookie_changed = sess.destroyed = True
            return sess
        n = now_ms()
        idle = n - row["last_seen"] > self.cfg.session_idle_s * 1000
        absolute = n > row["absolute_expires"]
        if idle or absolute:
            # B3: muddati o'tgan sessiya o'chiriladi
            self.db.run("DELETE FROM sessions WHERE id_hash = ?", row["id_hash"])
            if row["user_id"]:
                request.state.session_expired = True
                self.audit.write(
                    "session.expired", "info", user_id=row["user_id"],
                    ip=request.client.host if request.client else None,
                    details={"reason": "idle" if idle else "absolute"},
                )
            sess.cookie_changed = sess.destroyed = True
            return sess
        sess = Session(self, raw, row)
        if row["user_id"]:
            sess.dirty = True  # last_seen yangilanadi (idle hisoblagichi)
        return sess

    def commit(self, sess: Session, request, response) -> None:
        if not sess.destroyed and (sess.dirty or sess.cookie_changed):
            if not sess.id:
                sess.regenerate(sess.user_id, sess.data)
            n = now_ms()
            if not sess.persisted:
                self.db.run(
                    "INSERT INTO sessions(id_hash, ref, user_id, data, created_at, last_seen, absolute_expires, ip, user_agent) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    sha256(sess.id), sess.ref, sess.user_id, json.dumps(sess.data), sess.created_at, n,
                    sess.created_at + self.cfg.session_absolute_s * 1000,
                    request.client.host if request.client else None, (request.headers.get("user-agent") or "")[:200],
                )
                sess.persisted = True
            else:
                self.db.run(
                    "UPDATE sessions SET data = ?, user_id = ?, last_seen = ? WHERE id_hash = ?",
                    json.dumps(sess.data), sess.user_id, n, sha256(sess.id),
                )
            sess.dirty = False
        if sess.cookie_changed:
            if sess.destroyed or not sess.id:
                response.delete_cookie(self.cfg.cookie_name, path="/", secure=self.cfg.cookie_secure, httponly=True, samesite=self.cfg.cookie_samesite.lower())
            else:
                response.set_cookie(
                    self.cfg.cookie_name, sess.id, path="/", httponly=True,
                    secure=self.cfg.cookie_secure, samesite=self.cfg.cookie_samesite.lower(),
                )
