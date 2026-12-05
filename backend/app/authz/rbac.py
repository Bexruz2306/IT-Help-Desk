"""C1–C2: RBAC. Rollar va ruxsatlar bazada (roles, permissions, role_permissions, user_roles).
Ruxsatlar har bir so'rovda bazadan qayta o'qiladi — rol olib tashlansa darhol kuchga kiradi.

"Deny by default":
  1) middleware PUBLIC_ROUTES dan tashqari har qanday /api yo'l uchun autentifikatsiya talab qiladi;
  2) har bir himoyalangan marshrut require_permission(...) yoki require_login bilan belgilanadi;
     tests/test_routes.py barcha marshrutlarda shu belgi borligini tekshiradi."""
from __future__ import annotations

import re
import time

from starlette.requests import Request

from ..errors import ApiError

PUBLIC_ROUTES = [
    re.compile(p)
    for p in (
        r"^/api/health$",
        r"^/api/auth/me$",
        r"^/api/auth/login$",
        r"^/api/auth/login/2fa$",
        r"^/api/auth/register$",
        r"^/api/auth/verify-email$",
        r"^/api/auth/forgot-password$",
        r"^/api/auth/reset-password(/check)?$",
        r"^/api/auth/google$",
        r"^/api/auth/google/callback$",
        r"^/api/auth/google/link$",
    )
]


def is_public(path: str) -> bool:
    if not path.startswith("/api/") and path != "/api":
        return True  # frontend (React) statik fayllari — ma'lumot yo'q
    return any(p.match(path) for p in PUBLIC_ROUTES)


def load_user_context(db, user_id: int) -> dict | None:
    u = db.get(
        "SELECT id, email, display_name, password_hash IS NOT NULL AS has_password, email_verified, "
        "google_sub IS NOT NULL AS google_linked, totp_enabled, is_blocked, created_at FROM users WHERE id = ?",
        user_id,
    )
    if not u:
        return None
    roles = db.all(
        "SELECT r.name, r.title FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ? ORDER BY r.id", user_id
    )
    perms = db.all(
        "SELECT DISTINCT p.name FROM user_roles ur JOIN role_permissions rp ON rp.role_id = ur.role_id "
        "JOIN permissions p ON p.id = rp.permission_id WHERE ur.user_id = ?",
        user_id,
    )
    return {
        "id": u["id"],
        "email": u["email"],
        "displayName": u["display_name"],
        "hasPassword": bool(u["has_password"]),
        "emailVerified": bool(u["email_verified"]),
        "googleLinked": bool(u["google_linked"]),
        "totpEnabled": bool(u["totp_enabled"]),
        "isBlocked": bool(u["is_blocked"]),
        "roles": [r["name"] for r in roles],
        "roleTitles": [r["title"] for r in roles],
        "permissions": {p["name"] for p in perms},
    }


def public_user(u: dict | None) -> dict | None:
    if not u:
        return None
    return {**u, "permissions": sorted(u["permissions"])}


def can(user: dict | None, perm: str) -> bool:
    return bool(user and perm in user["permissions"])


class Rbac:
    def __init__(self, db, audit, cfg):
        self.db = db
        self.audit = audit
        self.cfg = cfg

    def load_user(self, request) -> None:
        """Sessiyadan foydalanuvchini yuklaydi; impersonation bo'lsa samarali foydalanuvchini almashtiradi."""
        st = request.state
        st.user = st.impersonator = st.impersonation = None
        s = st.session
        if not s.user_id:
            return
        actual = load_user_context(self.db, s.user_id)
        if not actual or actual["isBlocked"]:
            self.audit.write(
                "session.rejected", "denied", user_id=s.user_id,
                ip=request.client.host if request.client else None,
                details={"reason": "blocked" if actual else "deleted"},
            )
            s.destroy()
            return
        imp = s.get("impersonation")
        if imp:
            target = load_user_context(self.db, imp["targetId"])
            expired = time.time() * 1000 - imp["startedAt"] > self.cfg.impersonation_max_s * 1000
            if not target or target["isBlocked"] or expired or not can(actual, "admin:impersonate") or "admin" in target["roles"]:
                self.audit.write(
                    "impersonation.end", "info", user_id=imp["targetId"], impersonator_id=actual["id"],
                    target_type="user", target_id=imp["targetId"],
                    ip=request.client.host if request.client else None,
                    details={"reason": "timeout" if expired else "no_longer_allowed"},
                )
                s.unset("impersonation")
                st.user = actual
            else:
                st.user = target  # ruxsatlar — foydalanuvchiniki (admin huquqlari ishlatilmaydi)
                st.impersonator = actual
                st.impersonation = imp
        else:
            st.user = actual

    def deny(self, request, reason: str, *, target_type=None, target_id=None, details=None) -> ApiError:
        self.audit.log(
            request, "authz.denied", "denied", target_type=target_type, target_id=target_id,
            details={"method": request.method, "path": request.url.path, "reason": reason, **(details or {})},
        )
        return ApiError(403, "forbidden", "Sizda bu amalni bajarish uchun ruxsat yo'q.")

    def unauthenticated(self, request) -> ApiError:
        expired = getattr(request.state, "session_expired", False)
        if expired:
            self.audit.log(request, "authz.unauthenticated", "denied", details={"path": request.url.path, "reason": "session_expired"})
        return ApiError(
            401, "unauthenticated",
            "Sessiya muddati tugadi. Qayta kiring." if expired else "Bu sahifani ko'rish uchun tizimga kiring.",
            expired=expired,
        )

    # ---- FastAPI dependency'lari ----
    def require_permission(self, *perms: str):
        """Marshrut darajasidagi RBAC tekshiruvi. Barcha ko'rsatilgan ruxsatlar bo'lishi shart."""
        rbac = self

        async def dependency(request: Request):
            user = request.state.user
            if not user:
                raise rbac.unauthenticated(request)
            missing = [p for p in perms if p not in user["permissions"]]
            if missing:
                raise rbac.deny(request, "missing_permission", details={"required": missing})
            return user

        dependency.__authz__ = perms or ("authenticated",)
        return dependency

    def require_any(self, *perms: str):
        rbac = self

        async def dependency(request: Request):
            user = request.state.user
            if not user:
                raise rbac.unauthenticated(request)
            if not any(p in user["permissions"] for p in perms):
                raise rbac.deny(request, "missing_permission", details={"required_any": list(perms)})
            return user

        dependency.__authz__ = perms
        return dependency

    def forbid_during_impersonation(self):
        """Impersonation paytida xavfsizlik sozlamalarini (parol, 2FA, sessiyalar) o'zgartirish taqiqlanadi."""
        rbac = self

        async def dependency(request: Request):
            if request.state.impersonator:
                raise rbac.deny(request, "not_allowed_while_impersonating")

        return dependency

