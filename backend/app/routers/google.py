"""A4–A7: Google orqali kirish (Authorization Code + PKCE) va akkauntlarni xavfsiz bog'lash.
/api/auth/google va /callback — brauzer navigatsiyasi (fetch emas), shuning uchun natija redirect."""
from __future__ import annotations

import time
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from ..errors import ApiError
from ..security import google_oidc as oidc
from ..security.crypto import safe_equal
from ..security.password import verify_password
from ..security.redirect import safe_next
from ..security.totp import verify_totp
from .auth import ip_of

LINK_TTL_MS = 10 * 60 * 1000


class LinkIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    password: str = Field("", max_length=1024)
    code: str = Field("", max_length=10)


def now_ms() -> int:
    return int(time.time() * 1000)


def build(ctx) -> APIRouter:
    r = APIRouter(tags=["google"])
    db, cfg, audit, auth, throttle = ctx.db, ctx.cfg, ctx.audit, ctx.auth, ctx.throttle
    exchange_code = ctx.deps.get("exchange_code") or oidc.exchange_code
    jwks = ctx.deps.get("jwks") or oidc.JwksClient()

    def fail(request, reason: str, status: str = "denied") -> RedirectResponse:
        audit.log(request, "auth.google", status, details={"reason": reason})
        return RedirectResponse(f"/login?error={quote(reason.split(':')[0])}", status_code=303)

    def done(request, result: dict) -> RedirectResponse:
        return RedirectResponse("/login/2fa" if result["status"] == "2fa" else result["redirect"], status_code=303)

    # ---- 1–2-qadam: state, nonce, code_verifier yaratish va Google'ga yo'naltirish ----
    @r.get("/auth/google")
    async def start(request: Request, mode: str = "login", next: str = ""):
        if not cfg.google_enabled:
            return RedirectResponse("/login?error=google_disabled", status_code=303)
        st = request.state
        mode = "link" if mode == "link" else "login"
        if mode == "link" and (not st.user or st.impersonator):
            return RedirectResponse("/login", status_code=303)
        if mode == "login" and st.user:
            return RedirectResponse("/dashboard", status_code=303)
        ar = oidc.create_auth_request(cfg.google_client_id, cfg.google_redirect_uri)
        st.session.set("oauth", {
            "state": ar["state"], "nonce": ar["nonce"], "codeVerifier": ar["code_verifier"], "createdAt": now_ms(),
            "mode": mode, "linkUserId": st.user["id"] if mode == "link" else None, "next": safe_next(next),
        })
        audit.log(request, "auth.google_start", "info", details={"mode": mode})
        return RedirectResponse(ar["url"], status_code=303)

    # ---- 4–9-qadam: callback ----
    @r.get("/auth/google/callback")
    async def callback(request: Request, code: str = "", state: str = "", error: str = ""):
        sess = request.state.session
        flow = sess.get("oauth")
        sess.unset("oauth")  # state/nonce/verifier bir martalik

        if error:
            return fail(request, f"google_error:{error[:50]}")
        # 5-qadam: state CSRF tekshiruvi (A6). Yo'q yoki mos emas — kirish rad etiladi (T8)
        if not flow or not state or not safe_equal(state[:200], flow["state"]):
            return fail(request, "state_mismatch")
        if now_ms() - flow["createdAt"] > cfg.google_flow_ttl_s * 1000:
            return fail(request, "flow_expired")
        if not code:
            return fail(request, "code_missing")

        # 6–7-qadam: code + code_verifier -> tokenlar
        try:
            tokens = await exchange_code(code=code[:2048], code_verifier=flow["codeVerifier"], client_id=cfg.google_client_id,
                                         client_secret=cfg.google_client_secret, redirect_uri=cfg.google_redirect_uri)
        except oidc.OAuthError as e:
            return fail(request, f"token_exchange:{e.code}", "failure")

        # 8-qadam: id_token to'liq tekshiruvi (A5)
        try:
            claims = await oidc.verify_id_token(tokens.get("id_token"), client_id=cfg.google_client_id, nonce=flow["nonce"], jwks=jwks)
        except oidc.IdTokenError as e:
            return fail(request, f"id_token_{e.reason}", "failure")

        st = request.state
        # ---- Profil sozlamalaridan bog'lash (foydalanuvchi allaqachon kirgan) ----
        if flow["mode"] == "link":
            if not st.user or st.user["id"] != flow["linkUserId"] or st.impersonator:
                return fail(request, "link_session_changed")
            owner = db.get("SELECT id FROM users WHERE google_sub = ?", claims["sub"])
            if owner and owner["id"] != st.user["id"]:
                return fail(request, "google_already_linked")
            db.run("UPDATE users SET google_sub = ? WHERE id = ?", claims["sub"], st.user["id"])
            audit.log(request, "account.google_linked", "success", details={"via": "profile"})
            return RedirectResponse("/account?linked=1", status_code=303)

        # ---- Kirish ----
        by_sub = db.get("SELECT * FROM users WHERE google_sub = ?", claims["sub"])
        if by_sub:
            if by_sub["is_blocked"]:
                return fail(request, "blocked")
            return done(request, auth.begin_login(request, by_sub, "google", flow["next"]))

        by_email = auth.find_by_email(claims["email"])
        if not by_email:
            # Yangi foydalanuvchi: email Google tomonidan tasdiqlangan (email_verified tekshirildi)
            uid = auth.create_user(email=claims["email"], display_name=claims["name"][:80], email_verified=True, google_sub=claims["sub"])
            audit.log(request, "auth.register", "success", user_id=uid, details={"method": "google"})
            return done(request, auth.begin_login(request, auth.find_by_id(uid), "google", flow["next"]))
        if by_email["is_blocked"]:
            return fail(request, "blocked")
        if by_email["google_sub"]:
            return fail(request, "email_linked_to_other_google")

        # ---- A7: bir xil email bilan mavjud parol akkaunti ----
        if not by_email["email_verified"]:
            # Mahalliy akkaunt emaili tasdiqlanmagan — u boshqa shaxs tomonidan oldindan ochilgan bo'lishi mumkin
            # (pre-account takeover). Google email egaligini isbotladi: tasdiqlanmagan parol va 2FA olib tashlanadi.
            with db.tx():
                db.run("UPDATE users SET google_sub = ?, email_verified = 1, password_hash = NULL, totp_enabled = 0, totp_secret_enc = NULL WHERE id = ?",
                       claims["sub"], by_email["id"])
                db.run("DELETE FROM sessions WHERE user_id = ?", by_email["id"])
                db.run("DELETE FROM backup_codes WHERE user_id = ?", by_email["id"])
            audit.log(request, "account.google_linked", "success", user_id=by_email["id"], details={"via": "unverified_local_reset"})
            return done(request, auth.begin_login(request, auth.find_by_id(by_email["id"]), "google", flow["next"]))
        # Ikkala tomon tasdiqlangan — avtomatik bog'lanmaydi: mavjud akkaunt paroli so'raladi
        sess.set("pendingLink", {"userId": by_email["id"], "sub": claims["sub"], "email": claims["email"], "at": now_ms(), "next": flow["next"]})
        audit.log(request, "account.google_link_pending", "info", user_id=by_email["id"])
        return RedirectResponse("/link-google", status_code=303)

    # ---- A7: bog'lashni mavjud akkaunt paroli bilan tasdiqlash ----
    def pending_link(request):
        p = request.state.session.get("pendingLink")
        return p if p and now_ms() - p["at"] < LINK_TTL_MS else None

    @r.get("/auth/google/link")
    async def link_info(request: Request):
        p = pending_link(request)
        if not p:
            raise ApiError(404, "no_pending_link", "Bog'lash jarayoni topilmadi yoki muddati o'tgan.")
        u = auth.find_by_id(p["userId"])
        return {"email": p["email"], "needTotp": bool(u and u["totp_enabled"])}

    @r.post("/auth/google/link")
    async def link_confirm(body: LinkIn, request: Request):
        sess = request.state.session
        p = pending_link(request)
        if not p:
            raise ApiError(404, "no_pending_link", "Bog'lash jarayoni topilmadi yoki muddati o'tgan.")
        u = auth.find_by_id(p["userId"])
        if not u or u["is_blocked"] or u["google_sub"]:
            sess.unset("pendingLink")
            raise ApiError(400, "link_invalid", "Bog'lash mumkin emas.")
        if throttle.is_login_locked(u["email"], ip_of(request))["locked"]:
            sess.unset("pendingLink")
            raise ApiError(429, "locked", "Juda ko'p urinish. Keyinroq qayta urinib ko'ring.")
        ok = verify_password(body.password, u["password_hash"])
        if ok and u["totp_enabled"]:
            step = verify_totp(auth.decrypt_secret(u["totp_secret_enc"]), body.code, last_step=u["totp_last_step"])
            ok = step is not None
            if ok:
                db.run("UPDATE users SET totp_last_step = ? WHERE id = ?", step, u["id"])
        if not ok:
            throttle.login_failed(u["email"], ip_of(request))
            audit.log(request, "account.google_link", "failure", user_id=u["id"], details={"reason": "bad_credentials"})
            raise ApiError(401, "bad_credentials", "Parol yoki kod noto'g'ri.")
        db.run("UPDATE users SET google_sub = ? WHERE id = ?", p["sub"], u["id"])
        throttle.login_succeeded(u["email"])
        audit.log(request, "account.google_linked", "success", user_id=u["id"], details={"via": "password_confirmation"})
        # Parol (+TOTP) va Google allaqachon tasdiqlandi — to'g'ridan-to'g'ri kirish
        return auth.finish_login(request, u["id"], "google+password+totp" if u["totp_enabled"] else "google+password", p["next"])

    return r
