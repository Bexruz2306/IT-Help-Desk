"""A1 ro'yxatdan o'tish/kirish, A3 parol siyosati, A8 brute-force, A9 2FA bosqichi,
A10 parolni tiklash, B2 sessiya ID yangilanishi, B4 logout."""
from __future__ import annotations

import math
import re
import time

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from ..authz.rbac import public_user
from ..errors import ApiError, bad_request
from ..security.password import check_password_policy, hash_password, verify_password
from ..security.totp import verify_totp

EMAIL_RE = re.compile(r"^[^\s@<>()\[\],;:\"]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
PENDING_2FA_MS = 5 * 60 * 1000


class Model(BaseModel):
    model_config = ConfigDict(extra="ignore", str_max_length=1024)


class LoginIn(Model):
    email: str = Field("", max_length=254)
    password: str = ""
    next: str = Field("", max_length=300)


class CodeIn(Model):
    code: str = Field("", max_length=32)


class RegisterIn(Model):
    email: str = Field("", max_length=254)
    displayName: str = Field("", max_length=80)
    password: str = ""
    password2: str = ""


class EmailIn(Model):
    email: str = Field("", max_length=254)


class TokenIn(Model):
    token: str = Field("", max_length=100)


class ResetIn(Model):
    token: str = Field("", max_length=100)
    password: str = ""
    password2: str = ""


def ip_of(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def build(ctx) -> APIRouter:
    r = APIRouter(tags=["auth"])
    db, cfg, audit, auth, throttle, mailer, rbac = ctx.db, ctx.cfg, ctx.audit, ctx.auth, ctx.throttle, ctx.mailer, ctx.rbac
    from ..main import get_csrf

    @r.get("/health")
    async def health():
        return {"ok": True}

    @r.get("/auth/me")
    async def me(request: Request):
        """Joriy foydalanuvchi va CSRF token. React ilova ishga tushganda chaqiradi."""
        st = request.state
        return {
            "user": public_user(st.user),
            "impersonator": public_user(st.impersonator),
            "impersonation": st.impersonation,
            "csrf": get_csrf(st.session),
            "googleEnabled": cfg.google_enabled,
            "pending2fa": bool(st.session.get("pending2fa")),
        }

    # ---------------- Kirish (A1, A8) ----------------
    @r.post("/auth/login")
    async def login(body: LoginIn, request: Request):
        email = body.email.strip().lower()
        lock = throttle.is_login_locked(email, ip_of(request))
        if lock["locked"]:  # A8: bloklangan bo'lsa parol umuman tekshirilmaydi
            audit.log(request, "auth.login", "denied", user_id=None, details={"email": email, "reason": "locked"})
            raise ApiError(429, "locked", f"Juda ko'p muvaffaqiyatsiz urinish. {math.ceil(lock['retry_ms'] / 60000)} daqiqadan so'ng qayta urinib ko'ring.")

        user = auth.find_by_email(email)
        ok = verify_password(body.password, user["password_hash"] if user else None)  # foydalanuvchi bo'lmasa ham bcrypt
        if not ok:
            f = throttle.login_failed(email, ip_of(request))
            uid = user["id"] if user else None
            audit.log(request, "auth.login", "failure", user_id=uid, details={"email": email, "reason": "bad_credentials", "failures": f["failures"]})
            if f["locked_now"]:
                audit.log(request, "auth.lockout", "denied", user_id=uid, details={"email": email, "minutes": cfg.lock_seconds // 60})
            raise ApiError(401, "bad_credentials", "Email yoki parol noto'g'ri.")
        if user["is_blocked"]:
            audit.log(request, "auth.login", "denied", user_id=user["id"], details={"reason": "blocked"})
            raise ApiError(403, "blocked", "Akkaunt administrator tomonidan bloklangan.")
        if not user["email_verified"]:
            audit.log(request, "auth.login", "denied", user_id=user["id"], details={"reason": "email_not_verified"})
            raise ApiError(403, "email_not_verified", "Email hali tasdiqlanmagan. Pochtangizdagi havolani oching.")
        throttle.login_succeeded(email)
        return auth.begin_login(request, user, "password", body.next)

    # ---------------- 2FA bosqichi (A9) ----------------
    @r.post("/auth/login/2fa")
    async def login_2fa(body: CodeIn, request: Request):
        sess = request.state.session
        p = sess.get("pending2fa")
        if not p or time.time() * 1000 - p["at"] > PENDING_2FA_MS:
            sess.unset("pending2fa")
            raise ApiError(401, "no_pending_2fa", "Kirish jarayoni muddati o'tdi. Qaytadan kiring.")
        user = auth.find_by_id(p["userId"])
        if not user or user["is_blocked"] or not user["totp_enabled"]:
            sess.unset("pending2fa")
            raise ApiError(401, "no_pending_2fa", "Qaytadan kiring.")

        code = re.sub(r"\s+", "", body.code)
        method = None
        if re.fullmatch(r"\d{6}", code):
            step = verify_totp(auth.decrypt_secret(user["totp_secret_enc"]), code, last_step=user["totp_last_step"])
            if step is not None:
                db.run("UPDATE users SET totp_last_step = ? WHERE id = ?", step, user["id"])
                method = "totp"
        elif auth.use_backup_code(user["id"], code):
            method = "backup_code"

        if not method:
            p["tries"] += 1
            audit.log(request, "auth.2fa", "failure", user_id=user["id"], details={"tries": p["tries"]})
            if p["tries"] >= cfg.lock_max_failures:
                sess.unset("pending2fa")
                throttle.fail(throttle.email_key(user["email"]), 1)  # akkaunt 15 daqiqaga bloklanadi
                audit.log(request, "auth.lockout", "denied", user_id=user["id"], details={"reason": "2fa_failures"})
                raise ApiError(429, "locked", "Juda ko'p noto'g'ri kod. Akkaunt vaqtincha bloklandi.")
            sess.set("pending2fa", p)
            raise ApiError(401, "bad_code", "Kod noto'g'ri yoki eskirgan.")
        audit.log(request, "auth.2fa", "success", user_id=user["id"], details={"method": method})
        extra = {"remainingBackupCodes": auth.remaining_backup_codes(user["id"])} if method == "backup_code" else {}
        return auth.finish_login(request, user["id"], f"{p['method']}+{method}", p["next"], **extra)

    # ---------------- Ro'yxatdan o'tish (A1, A3) ----------------
    @r.post("/auth/register")
    async def register(body: RegisterIn, request: Request):
        email, name = body.email.strip().lower(), body.displayName.strip()
        errors = []
        if not EMAIL_RE.match(email):
            errors.append("Email manzili noto'g'ri")
        if len(name) < 2:
            errors.append("Ism kamida 2 belgidan iborat bo'lsin")
        if body.password != body.password2:
            errors.append("Parollar mos emas")
        errors += check_password_policy(body.password, email=email, display_name=name, min_length=cfg.password_min, max_bytes=cfg.password_max_bytes)
        if errors:
            raise bad_request(errors[0], errors=errors)

        existing = auth.find_by_email(email)
        if existing:
            # Email mavjudligi oshkor qilinmaydi: javob bir xil, egasiga ogohlantirish xati
            mailer.send(existing["email"], "IT Help Desk: ro'yxatdan o'tishga urinish",
                        f"Kimdir sizning emailingiz bilan ro'yxatdan o'tishga urindi. Agar bu siz bo'lsangiz, {cfg.base_url}/forgot-password orqali parolni tiklang.")
            audit.log(request, "auth.register", "failure", user_id=existing["id"], details={"reason": "email_exists"})
        else:
            uid = auth.create_user(email=email, display_name=name, password_hash=hash_password(body.password, cfg.bcrypt_cost))
            token = auth.issue_token(uid, "verify", cfg.verify_ttl_s)
            mailer.send(email, "IT Help Desk: emailni tasdiqlang",
                        f"Emailingizni tasdiqlash uchun havolani oching (24 soat amal qiladi):\n{cfg.base_url}/verify-email?token={token}")
            audit.log(request, "auth.register", "success", user_id=uid, target_type="user", target_id=uid)
        return {"ok": True, "message": "Agar bu email bilan ro'yxatdan o'tish mumkin bo'lsa, tasdiqlash havolasi yuborildi. Pochtangizni tekshiring.", "devOutbox": not cfg.smtp_host}

    @r.post("/auth/verify-email")
    async def verify_email(body: TokenIn, request: Request):
        row = auth.check_token(body.token, "verify", consume=True)
        if not row:
            audit.log(request, "auth.verify_email", "failure", details={"reason": "invalid_or_expired"})
            raise bad_request("Tasdiqlash havolasi yaroqsiz yoki muddati o'tgan.")
        db.run("UPDATE users SET email_verified = 1 WHERE id = ?", row["user_id"])
        audit.log(request, "auth.verify_email", "success", user_id=row["user_id"])
        return {"ok": True}

    # ---------------- Parolni tiklash (A10) ----------------
    @r.post("/auth/forgot-password")
    async def forgot(body: EmailIn, request: Request):
        email = body.email.strip().lower()
        key = f"reset:{email}"
        st = throttle.status(key)  # pochta bombardimoniga qarshi: 15 daqiqada 3 ta so'rov
        user = auth.find_by_email(email) if EMAIL_RE.match(email) else None
        if not st["locked"]:
            throttle.fail(key, 3)
        if user and not user["is_blocked"] and not st["locked"]:
            token = auth.issue_token(user["id"], "reset", cfg.reset_ttl_s)
            mailer.send(user["email"], "IT Help Desk: parolni tiklash",
                        f"Parolni tiklash uchun havola (15 daqiqa amal qiladi, bir marta ishlatiladi):\n{cfg.base_url}/reset-password?token={token}\n\n"
                        "Agar bu so'rovni siz yubormagan bo'lsangiz, xatni e'tiborsiz qoldiring.")
            audit.log(request, "auth.reset_requested", "success", user_id=user["id"])
        else:
            audit.log(request, "auth.reset_requested", "info", details={"email": email, "reason": "throttled_or_blocked" if user else "unknown_email"})
        # Email mavjudligini oshkor qilmaydigan bir xil javob
        return {"ok": True, "message": "Agar bu email tizimda ro'yxatdan o'tgan bo'lsa, unga parolni tiklash havolasi yuborildi. Havola 15 daqiqa amal qiladi.", "devOutbox": not cfg.smtp_host}

    @r.post("/auth/reset-password/check")
    async def reset_check(body: TokenIn):
        if not auth.check_token(body.token, "reset"):
            raise bad_request("Parolni tiklash havolasi yaroqsiz, ishlatilgan yoki muddati o'tgan (15 daqiqa).")
        return {"ok": True}

    @r.post("/auth/reset-password")
    async def reset(body: ResetIn, request: Request):
        row = auth.check_token(body.token, "reset")
        if not row:
            audit.log(request, "auth.reset_password", "failure", details={"reason": "invalid_or_expired"})
            raise bad_request("Parolni tiklash havolasi yaroqsiz, ishlatilgan yoki muddati o'tgan.")
        user = auth.find_by_id(row["user_id"])
        errors = check_password_policy(body.password, email=user["email"], display_name=user["display_name"], min_length=cfg.password_min, max_bytes=cfg.password_max_bytes)
        if body.password != body.password2:
            errors.append("Parollar mos emas")
        if errors:
            raise bad_request(errors[0], errors=errors)
        if not auth.check_token(body.token, "reset", consume=True):
            raise bad_request("Havola allaqachon ishlatilgan.")
        # Email orqali tiklash = email egaligi isbotlandi
        db.run("UPDATE users SET password_hash = ?, password_changed_at = ?, email_verified = 1 WHERE id = ?",
               hash_password(body.password, cfg.bcrypt_cost), int(time.time() * 1000), user["id"])
        killed = ctx.sessions.destroy_all_for_user(user["id"])  # barcha eski sessiyalar bekor qilinadi
        throttle.reset(throttle.email_key(user["email"]))
        audit.log(request, "auth.reset_password", "success", user_id=user["id"], details={"sessionsRevoked": killed})
        return {"ok": True}

    # ---------------- Chiqish (B4) ----------------
    @r.post("/auth/logout")
    async def logout(request: Request, user=Depends(rbac.require_permission())):
        st = request.state
        audit.log(request, "auth.logout", "success",
                  user_id=st.impersonator["id"] if st.impersonator else user["id"], impersonator_id=None,
                  details={"wasImpersonating": user["id"]} if st.impersonator else None)
        st.session.destroy()  # serverdagi yozuv o'chiriladi, eski cookie endi ishlamaydi
        return {"ok": True}

    @r.get("/dashboard")
    async def dashboard(user=Depends(rbac.require_permission())):
        from ..authz.policies import ticket_visibility_filter

        where, params = ticket_visibility_filter(user)  # statistika ham faqat ko'rinadigan tiketlar bo'yicha
        c = db.get(
            "SELECT SUM(t.created_by = ? AND t.status IN ('open','in_progress')) AS myOpen, "
            "SUM(t.assignee_id = ? AND t.status IN ('open','in_progress')) AS assignedOpen, "
            "SUM(t.assignee_id IS NULL AND t.status = 'open') AS unassigned, "
            f"SUM(t.status = 'closed') AS closed, COUNT(*) AS total FROM tickets t WHERE {where}",
            user["id"], user["id"], *params,
        )
        return {k: v or 0 for k, v in c.items()}

    return r
