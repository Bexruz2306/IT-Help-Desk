"""A8 / T5: brute-force himoyasi.
 - email kaliti: 5 ta ketma-ket xato -> 15 daqiqa bloklash (email mavjud bo'lmasa ham —
   shuning uchun bloklash xabari orqali email mavjudligini aniqlab bo'lmaydi);
 - IP kaliti: 15 daqiqada 30 ta xato -> 15 daqiqa bloklash;
 - boshqa kalitlar: 2FA kodlari, parol tiklash so'rovlari."""
from __future__ import annotations

import time


def _now() -> int:
    return int(time.time() * 1000)


class Throttle:
    def __init__(self, db, cfg):
        self.db = db
        self.max = cfg.lock_max_failures
        self.lock_ms = cfg.lock_seconds * 1000
        self.ip_max = cfg.ip_max_failures
        self.window_ms = cfg.throttle_window_s * 1000

    def status(self, key: str) -> dict:
        row = self.db.get("SELECT * FROM login_throttle WHERE key = ?", key)
        now = _now()
        if not row:
            return {"locked": False, "failures": 0}
        if row["locked_until"] and row["locked_until"] > now:
            return {"locked": True, "failures": row["failures"], "retry_ms": row["locked_until"] - now}
        return {"locked": False, "failures": row["failures"]}

    def fail(self, key: str, limit: int) -> dict:
        now = _now()
        row = self.db.get("SELECT * FROM login_throttle WHERE key = ?", key)
        if not row or now - row["first_failure"] > self.window_ms or (row["locked_until"] and row["locked_until"] <= now):
            locked_until = now + self.lock_ms if limit <= 1 else None
            self.db.run(
                "INSERT INTO login_throttle(key, failures, first_failure, locked_until) VALUES (?, 1, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET failures = 1, first_failure = excluded.first_failure, locked_until = excluded.locked_until",
                key, now, locked_until,
            )
            return {"failures": 1, "locked_now": bool(locked_until)}
        failures = row["failures"] + 1
        locked_until = now + self.lock_ms if failures >= limit else None
        self.db.run("UPDATE login_throttle SET failures = ?, locked_until = ? WHERE key = ?", failures, locked_until, key)
        return {"failures": failures, "locked_now": bool(locked_until)}

    def reset(self, key: str) -> None:
        self.db.run("DELETE FROM login_throttle WHERE key = ?", key)

    @staticmethod
    def email_key(email: str) -> str:
        return f"email:{(email or '').strip().lower()}"

    def is_login_locked(self, email: str, ip: str) -> dict:
        e = self.status(self.email_key(email))
        i = self.status(f"ip:{ip}")
        if e["locked"] or i["locked"]:
            return {"locked": True, "retry_ms": max(e.get("retry_ms", 0), i.get("retry_ms", 0))}
        return {"locked": False}

    def login_failed(self, email: str, ip: str) -> dict:
        r = self.fail(self.email_key(email), self.max)
        self.fail(f"ip:{ip}", self.ip_max)
        return r

    def login_succeeded(self, email: str) -> None:
        self.reset(self.email_key(email))
