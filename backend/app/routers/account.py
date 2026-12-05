"""Foydalanuvchining o'z hisobi: profil (T4 mass assignment himoyasi), parol, TOTP 2FA (A9),
sessiyalar va "barcha qurilmalardan chiqish" (B4), Google'ni uzish, o'z faoliyati."""
from __future__ import annotations

import time

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from ..errors import ApiError, bad_request
from ..security.password import check_password_policy, hash_password, verify_password
from ..security.totp import generate_secret, otpauth_url, verify_totp


class ProfileIn(BaseModel):
    # extra="allow" — ortiqcha maydonlar qabul qilinadi, lekin ISHLATILMAYDI va auditga "ignoredFields" sifatida yoziladi
    model_config = ConfigDict(extra="allow")
    displayName: str = Field("", max_length=80)


class PasswordIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    currentPassword: str = Field("", max_length=1024)
    password: str = Field("", max_length=1024)
    password2: str = Field("", max_length=1024)


class CodeIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    code: str = Field("", max_length=20)


def build(ctx) -> APIRouter:
    r = APIRouter(tags=["account"])
    db, cfg, audit, auth, rbac, sessions = ctx.db, ctx.cfg, ctx.audit, ctx.auth, ctx.rbac, ctx.sessions
    manage = Depends(rbac.require_permission("account:manage"))
    no_imp = Depends(rbac.forbid_during_impersonation())

    @r.get("/account")
    async def account(user=manage):
        return {"backupCodesLeft": auth.remaining_backup_codes(user["id"])}

    @r.patch("/account/profile")
    async def profile(body: ProfileIn, request: Request, user=manage):
        """T4: faqat oq ro'yxatdagi maydon (displayName) yangilanadi. role, email, is_admin va h.k. e'tiborsiz."""
        name = body.displayName.strip()
        if len(name) < 2:
            raise bad_request("Ism kamida 2 belgidan iborat bo'lsin")
        ignored = sorted((body.model_extra or {}).keys())
        db.run("UPDATE users SET display_name = ? WHERE id = ?", name, user["id"])
        audit.log(request, "account.profile_updated", "success", details={"ignoredFields": ignored} if ignored else None)
        return {"ok": True}

    @r.post("/account/password", dependencies=[no_imp])
    async def change_password(body: PasswordIn, request: Request, user=manage):
        u = auth.find_by_id(user["id"])
        if u["password_hash"] and not verify_password(body.currentPassword, u["password_hash"]):
            audit.log(request, "account.password_change", "failure", details={"reason": "bad_current_password"})
            raise bad_request("Joriy parol noto'g'ri")
        errors = check_password_policy(body.password, email=u["email"], display_name=u["display_name"], min_length=cfg.password_min, max_bytes=cfg.password_max_bytes)
        if body.password != body.password2:
            errors.append("Parollar mos emas")
        if errors:
            raise bad_request(errors[0], errors=errors)
        db.run("UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?",
               hash_password(body.password, cfg.bcrypt_cost), int(time.time() * 1000), u["id"])
        sess = request.state.session
        killed = sessions.destroy_all_for_user(u["id"], sess.id)  # boshqa qurilmalar chiqariladi
        sess.regenerate(u["id"], {"authMethod": sess.get("authMethod"), "authAt": int(time.time() * 1000)})
        audit.log(request, "account.password_change", "success", details={"otherSessionsRevoked": killed})
        return {"ok": True, "message": "Parol o'zgartirildi. Boshqa qurilmalardagi sessiyalar yopildi."}

    # ---------------- TOTP 2FA (A9) ----------------
    @r.post("/account/2fa/setup", dependencies=[no_imp])
    async def totp_setup(request: Request, user=manage):
        if user["totpEnabled"]:
            raise bad_request("2FA allaqachon yoqilgan")
        # Sir avval sessiyada; foydalanuvchi to'g'ri kod kiritgandan keyingina bazaga (shifrlangan holda) yoziladi
        sess = request.state.session
        secret = sess.get("totpSetup") or generate_secret()
        sess.set("totpSetup", secret)
        return {"secret": secret, "otpauth": otpauth_url(secret, user["email"])}

    @r.post("/account/2fa/enable", dependencies=[no_imp])
    async def totp_enable(body: CodeIn, request: Request, user=manage):
        sess = request.state.session
        secret = sess.get("totpSetup")
        if not secret or user["totpEnabled"]:
            raise bad_request("Avval 2FA sozlashni boshlang")
        step = verify_totp(secret, body.code)
        if step is None:
            raise bad_request("Kod noto'g'ri. Telefoningizdagi vaqt to'g'riligini tekshiring.")
        db.run("UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, totp_last_step = ? WHERE id = ?", auth.encrypt_secret(secret), step, user["id"])
        sess.unset("totpSetup")
        codes = auth.replace_backup_codes(user["id"])
        audit.log(request, "account.2fa_enabled", "success")
        return {"codes": codes}

    def check_second_factor(user, code) -> bool:
        u = auth.find_by_id(user["id"])
        if not u["totp_enabled"]:
            return False
        step = verify_totp(auth.decrypt_secret(u["totp_secret_enc"]), code, last_step=u["totp_last_step"])
        if step is None:
            return False
        db.run("UPDATE users SET totp_last_step = ? WHERE id = ?", step, u["id"])
        return True

    @r.post("/account/2fa/disable", dependencies=[no_imp])
    async def totp_disable(body: CodeIn, request: Request, user=manage):
        if not check_second_factor(user, body.code):
            audit.log(request, "account.2fa_disabled", "failure", details={"reason": "bad_code"})
            raise bad_request("2FA kodi noto'g'ri")
        with db.tx():
            db.run("UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = NULL WHERE id = ?", user["id"])
            db.run("DELETE FROM backup_codes WHERE user_id = ?", user["id"])
        audit.log(request, "account.2fa_disabled", "success")
        return {"ok": True}

    @r.post("/account/2fa/backup-codes", dependencies=[no_imp])
    async def backup_codes(body: CodeIn, request: Request, user=manage):
        if not check_second_factor(user, body.code):
            raise bad_request("2FA kodi noto'g'ri")
        codes = auth.replace_backup_codes(user["id"])
        audit.log(request, "account.backup_codes_regenerated", "success")
        return {"codes": codes}

    @r.post("/account/google/unlink", dependencies=[no_imp])
    async def google_unlink(request: Request, user=manage):
        if not user["hasPassword"]:
            raise bad_request("Avval parol o'rnating — aks holda akkauntga kirish imkoni qolmaydi.")
        db.run("UPDATE users SET google_sub = NULL WHERE id = ?", user["id"])
        audit.log(request, "account.google_unlinked", "success")
        return {"ok": True}

    # ---------------- Sessiyalar (B4) ----------------
    @r.get("/account/sessions")
    async def my_sessions(request: Request, user=manage):
        s = request.state.session
        return {"sessions": sessions.list_for_user(s.user_id), "currentRef": s.ref, "idleMinutes": cfg.session_idle_s // 60}

    @r.delete("/account/sessions/{ref}", dependencies=[no_imp])
    async def revoke_session(ref: str, request: Request, user=manage):
        # Obyekt darajasidagi tekshiruv: faqat o'z sessiyasi (WHERE user_id = ?)
        n = db.run("DELETE FROM sessions WHERE ref = ? AND user_id = ?", ref[:40], user["id"]).rowcount
        if not n:
            raise rbac.deny(request, "session_not_owned", target_type="session", target_id=ref[:40])
        audit.log(request, "session.revoked", "success", target_type="session", target_id=ref[:40])
        current = ref == request.state.session.ref
        if current:
            request.state.session.destroy()
        return {"ok": True, "loggedOut": current}

    @r.post("/account/sessions/revoke-all", dependencies=[no_imp])
    async def revoke_all(request: Request, user=manage):
        n = sessions.destroy_all_for_user(user["id"])
        audit.log(request, "session.revoked_all", "success", details={"count": n})
        request.state.session.destroy()
        return {"ok": True}

    # ---------------- O'z faoliyati (admin impersonation qaydlari bilan) ----------------
    @r.get("/account/activity")
    async def activity(user=manage):
        rows = db.all(
            "SELECT a.id, a.ts, a.event, a.result, a.ip, a.impersonator_id, u.email AS impersonator_email "
            "FROM audit_log a LEFT JOIN users u ON u.id = a.impersonator_id WHERE a.user_id = ? ORDER BY a.id DESC LIMIT 100",
            user["id"],
        )
        return {"rows": rows}

    return r
