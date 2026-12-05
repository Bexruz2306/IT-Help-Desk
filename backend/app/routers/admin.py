"""C5: administrator paneli — rollarni berish/olish (o'z rolini o'zgartirish taqiqlangan), bloklash,
faol sessiyalar, audit jurnali.
16-variant: impersonation — admin foydalanuvchi nomidan kiradi; banner ko'rsatiladi,
auditda ikkala ID (user_id va impersonator_id) yoziladi."""
from __future__ import annotations

import json
import time
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from ..authz.rbac import load_user_context, public_user
from ..db.rbac_seed import ROLES
from ..errors import ApiError, bad_request, not_found
from ..security.password import verify_password
from ..security.totp import verify_totp

ROLE_NAMES = {r["name"] for r in ROLES}


class RoleIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    role: str = Field(max_length=40)
    action: Literal["grant", "revoke"]


class BlockIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    action: Literal["block", "unblock"]


class ImpersonateIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    reason: str = Field("", max_length=300)
    password: str = Field("", max_length=1024)
    code: str = Field("", max_length=10)


def build(ctx) -> APIRouter:
    r = APIRouter(tags=["admin"])
    db, cfg, audit, auth, rbac, sessions = ctx.db, ctx.cfg, ctx.audit, ctx.auth, ctx.rbac, ctx.sessions
    perm = rbac.require_permission

    def target(uid: int) -> dict:
        u = load_user_context(db, uid)
        if not u:
            raise not_found("Foydalanuvchi topilmadi.")
        return u

    @r.get("/admin/users")
    async def users(q: str = "", user=Depends(perm("admin:users:read"))):
        q = q[:100].strip()
        rows = db.all(
            "SELECT u.id, u.email, u.display_name, u.is_blocked, u.totp_enabled, u.google_sub IS NOT NULL AS google, u.email_verified, u.created_at, "
            "(SELECT GROUP_CONCAT(r.title, ', ') FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = u.id) AS roles, "
            "(SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id) AS sessions "
            "FROM users u WHERE (? = '' OR u.email LIKE ? OR u.display_name LIKE ?) ORDER BY u.id",
            q, f"%{q}%", f"%{q}%",
        )
        return {"users": rows}

    @r.get("/admin/users/{uid}")
    async def user_detail(uid: int, user=Depends(perm("admin:users:read"))):
        u = target(uid)
        return {"user": public_user(u), "roles": ROLES, "isSelf": u["id"] == user["id"], "sessions": sessions.list_for_user(u["id"])}

    @r.post("/admin/users/{uid}/roles")
    async def change_role(uid: int, body: RoleIn, request: Request, user=Depends(perm("admin:roles:manage"))):
        u = target(uid)
        # O'z rolini o'zi o'zgartira olmaydi (privilege escalation / o'zini qulflab qo'yishga qarshi)
        if u["id"] == user["id"]:
            raise rbac.deny(request, "self_role_change", target_type="user", target_id=u["id"], details={"role": body.role, "action": body.action})
        if body.role not in ROLE_NAMES:
            raise bad_request("Noma'lum rol.")
        if body.action == "revoke" and body.role == "admin":
            n = db.get("SELECT COUNT(*) AS n FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE r.name = 'admin'")["n"]
            if n <= 1:
                raise bad_request("Oxirgi administratorni olib tashlab bo'lmaydi")
        if body.action == "grant":
            db.run("INSERT OR IGNORE INTO user_roles(user_id, role_id, granted_by, granted_at) SELECT ?, id, ?, ? FROM roles WHERE name = ?",
                   u["id"], user["id"], int(time.time() * 1000), body.role)
        else:
            db.run("DELETE FROM user_roles WHERE user_id = ? AND role_id = (SELECT id FROM roles WHERE name = ?)", u["id"], body.role)
        audit.log(request, "admin.role_granted" if body.action == "grant" else "admin.role_revoked", "success",
                  target_type="user", target_id=u["id"], details={"role": body.role})
        return {"ok": True}

    @r.post("/admin/users/{uid}/block")
    async def block(uid: int, body: BlockIn, request: Request, user=Depends(perm("admin:users:block"))):
        u = target(uid)
        if u["id"] == user["id"]:
            raise rbac.deny(request, "self_block", target_type="user", target_id=u["id"])
        is_block = body.action == "block"
        db.run("UPDATE users SET is_blocked = ? WHERE id = ?", 1 if is_block else 0, u["id"])
        killed = sessions.destroy_all_for_user(u["id"]) if is_block else 0
        audit.log(request, "admin.user_blocked" if is_block else "admin.user_unblocked", "success",
                  target_type="user", target_id=u["id"], details={"sessionsRevoked": killed})
        return {"ok": True}

    @r.get("/admin/sessions")
    async def all_sessions(request: Request, user=Depends(perm("admin:sessions:manage"))):
        out = []
        for s in sessions.list_all():
            data = json.loads(s.pop("data"))
            s["impersonating"] = data.get("impersonation", {}).get("targetId") if data.get("impersonation") else None
            out.append(s)
        return {"sessions": out, "currentRef": request.state.session.ref}

    @r.delete("/admin/sessions/{ref}")
    async def revoke(ref: str, request: Request, user=Depends(perm("admin:sessions:manage"))):
        row = db.get("SELECT user_id FROM sessions WHERE ref = ?", ref[:40])
        if not row:
            raise not_found("Sessiya topilmadi.")
        sessions.delete_by_ref(ref[:40])
        audit.log(request, "admin.session_revoked", "success", target_type="session", target_id=ref[:40], details={"ownerId": row["user_id"]})
        return {"ok": True}

    @r.get("/admin/audit")
    async def audit_log(event: str = "", user_id: str = "", result: str = "", user=Depends(perm("admin:audit:read"))):
        conds, params = [], []
        if event:
            conds.append("a.event LIKE ?")
            params.append(f"{event[:60]}%")
        if user_id.isdigit():
            conds.append("(a.user_id = ? OR a.impersonator_id = ?)")
            params += [int(user_id), int(user_id)]
        if result in {"success", "failure", "denied", "info"}:
            conds.append("a.result = ?")
            params.append(result)
        rows = db.all(
            "SELECT a.id, a.ts, a.event, a.result, a.user_id, a.impersonator_id, a.target_type, a.target_id, a.ip, a.details, "
            "u.email AS user_email, i.email AS impersonator_email FROM audit_log a "
            "LEFT JOIN users u ON u.id = a.user_id LEFT JOIN users i ON i.id = a.impersonator_id "
            f"{'WHERE ' + ' AND '.join(conds) if conds else ''} ORDER BY a.id DESC LIMIT 300",
            *params,
        )
        return {"rows": rows, "chain": audit.verify_chain()}

    # ---- Impersonation (16-variant) ----
    @r.post("/admin/users/{uid}/impersonate")
    async def impersonate(uid: int, body: ImpersonateIn, request: Request, user=Depends(perm("admin:impersonate"))):
        u = target(uid)
        admin = auth.find_by_id(user["id"])
        if u["id"] == admin["id"]:
            raise rbac.deny(request, "impersonate_self", target_type="user", target_id=u["id"])
        # Boshqa admin nomidan kirish taqiqlanadi (huquqlarni kengaytirishga qarshi)
        if "admin" in u["roles"]:
            raise rbac.deny(request, "impersonate_admin", target_type="user", target_id=u["id"])
        if u["isBlocked"]:
            raise bad_request("Bloklangan foydalanuvchi nomidan kirib bo'lmaydi.")
        reason = body.reason.strip()
        if len(reason) < 5:
            raise bad_request("Sababni kiriting (kamida 5 belgi).")
        # Step-up: admin o'zini qayta tasdiqlaydi (2FA bo'lsa TOTP, aks holda parol)
        ok = False
        if admin["totp_enabled"]:
            step = verify_totp(auth.decrypt_secret(admin["totp_secret_enc"]), body.code, last_step=admin["totp_last_step"])
            if step is not None:
                db.run("UPDATE users SET totp_last_step = ? WHERE id = ?", step, admin["id"])
                ok = True
        elif admin["password_hash"]:
            ok = verify_password(body.password, admin["password_hash"])
        if not ok:
            audit.log(request, "impersonation.start", "failure", target_type="user", target_id=u["id"], details={"reason": "reauth_failed"})
            raise ApiError(401, "reauth_failed", "Qayta tasdiqlash muvaffaqiyatsiz (parol yoki kod noto'g'ri).")
        sess = request.state.session
        # Yangi sessiya ID; sessiya egasi — admin, samarali foydalanuvchi — u
        sess.regenerate(admin["id"], {
            "authMethod": sess.get("authMethod"), "authAt": sess.get("authAt"),
            "impersonation": {"targetId": u["id"], "startedAt": int(time.time() * 1000), "reason": reason},
        })
        audit.log(request, "impersonation.start", "success", user_id=u["id"], impersonator_id=admin["id"],
                  target_type="user", target_id=u["id"], details={"reason": reason})
        return {"ok": True}

    @r.get("/admin/impersonation-info")
    async def impersonation_info(user=Depends(perm("admin:impersonate"))):
        a = auth.find_by_id(user["id"])
        return {"needTotp": bool(a["totp_enabled"]), "maxMinutes": cfg.impersonation_max_s // 60}

    # Impersonation'ni tugatish — admin huquqlari talab qilinmaydi (samarali foydalanuvchi oddiy user)
    @r.post("/impersonation/stop")
    async def stop(request: Request, user=Depends(perm())):
        st = request.state
        if not st.impersonator:
            return {"ok": True, "redirect": "/dashboard"}
        admin, tgt, sess = st.impersonator, st.user, st.session
        data = {"authMethod": sess.get("authMethod"), "authAt": sess.get("authAt")}
        sess.regenerate(admin["id"], data)
        audit.log(request, "impersonation.end", "success", user_id=tgt["id"], impersonator_id=admin["id"],
                  target_type="user", target_id=tgt["id"], details={"reason": "manual"})
        return {"ok": True, "redirect": f"/admin/users/{tgt['id']}"}

    return r
