"""D1: kirish, chiqish, muvaffaqiyatsiz urinish, rol o'zgarishi, ruxsat rad etilishi jurnalga yoziladi
(vaqt, foydalanuvchi, IP, natija).
D2: jurnalga parol, token, kod va maxfiy kalitlar yozilmaydi — redact() ularni olib tashlaydi.
Qo'shimcha: har bir yozuv oldingisining xeshini saqlaydi (hash chain) — qo'lda o'zgartirish aniqlanadi."""
from __future__ import annotations

import json
import re
import time

from .security.crypto import sha256

SENSITIVE = re.compile(r"pass|token|secret|code|otp|totp|cookie|sid|verifier|nonce|state|authorization|hash", re.I)
GENESIS = "0" * 64
FIELDS = ["ts", "event", "result", "user_id", "impersonator_id", "target_type", "target_id", "ip", "user_agent", "details"]


def redact(value, depth: int = 0):
    if value is None or depth > 4:
        return value
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if SENSITIVE.search(k) else redact(v, depth + 1)) for k, v in value.items()}
    if isinstance(value, str) and len(value) > 500:
        return value[:500] + "…"
    return value


def _row_hash(prev: str, row: dict) -> str:
    return sha256(prev + json.dumps([row.get(f) for f in FIELDS], ensure_ascii=False, separators=(",", ":")))


class Audit:
    def __init__(self, db):
        self.db = db

    def write(self, event: str, result: str = "info", *, user_id=None, impersonator_id=None, target_type=None,
              target_id=None, ip=None, user_agent=None, details=None) -> None:
        row = {
            "ts": int(time.time() * 1000),
            "event": event,
            "result": result,
            "user_id": user_id,
            "impersonator_id": impersonator_id,
            "target_type": target_type,
            "target_id": None if target_id is None else str(target_id),
            "ip": ip,
            "user_agent": (user_agent or "")[:200] or None,
            "details": json.dumps(redact(details), ensure_ascii=False) if details else None,
        }
        with self.db.tx():
            last = self.db.get("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1")
            prev = last["hash"] if last else GENESIS
            self.db.run(
                "INSERT INTO audit_log(ts, event, result, user_id, impersonator_id, target_type, target_id, ip, user_agent, details, prev_hash, hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                *[row[f] for f in FIELDS], prev, _row_hash(prev, row),
            )

    _UNSET = object()

    def log(self, request, event: str, result: str, *, user_id=_UNSET, impersonator_id=_UNSET, **extra) -> None:
        """So'rov kontekstidan yozish. Impersonation paytida user_id = foydalanuvchi (kimning nomidan),
        impersonator_id = haqiqiy admin — ikkala ID ham yoziladi (16-variant talabi)."""
        st = request.state
        user = getattr(st, "user", None)
        imp = getattr(st, "impersonator", None)
        self.write(
            event,
            result,
            user_id=(user["id"] if user else None) if user_id is self._UNSET else user_id,
            impersonator_id=(imp["id"] if imp else None) if impersonator_id is self._UNSET else impersonator_id,
            ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            **extra,
        )

    def verify_chain(self) -> dict:
        """Zanjir yaxlitligini tekshiradi."""
        prev = GENESIS
        for row in self.db.all("SELECT * FROM audit_log ORDER BY id"):
            if row["prev_hash"] != prev or _row_hash(prev, row) != row["hash"]:
                return {"ok": False, "brokenAt": row["id"]}
            prev = row["hash"]
        return {"ok": True, "brokenAt": None}
