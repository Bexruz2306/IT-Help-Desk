"""Variant resursi — tiketlar. C2 (RBAC har bir endpointda), C3 (obyekt darajasida, IDOR'ga qarshi),
C4 (ABAC: texnik faqat o'ziga biriktirilgan tiketni yopadi)."""
from __future__ import annotations

import time
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from ..authz import policies as P
from ..authz.rbac import load_user_context
from ..errors import bad_request, not_found

CATEGORIES = {"hardware": "Qurilma", "software": "Dastur", "network": "Tarmoq", "access": "Kirish huquqi", "other": "Boshqa"}
PRIORITIES = {"low": "Past", "medium": "O'rta", "high": "Yuqori", "critical": "Kritik"}
STATUSES = {"open": "Ochiq", "in_progress": "Jarayonda", "closed": "Yopilgan", "cancelled": "Bekor qilingan"}


class TicketIn(BaseModel):
    # Mass assignment'ga qarshi: faqat shu maydonlar olinadi (status, assignee_id, created_by e'tiborsiz)
    model_config = ConfigDict(extra="ignore")
    title: str = Field(min_length=5, max_length=150)
    description: str = Field(min_length=10, max_length=5000)
    category: Literal["hardware", "software", "network", "access", "other"]
    priority: Literal["low", "medium", "high", "critical"]


class CommentIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    body: str = Field(min_length=1, max_length=3000)


class AssignIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    assigneeId: int


class CloseIn(BaseModel):
    model_config = ConfigDict(extra="ignore")  # assignee_id va h.k. yuborilsa ham e'tiborsiz (T12)
    resolution: str = Field(min_length=3, max_length=2000)


def now_ms() -> int:
    return int(time.time() * 1000)


def build(ctx) -> APIRouter:
    r = APIRouter(tags=["tickets"])
    db, audit, rbac = ctx.db, ctx.audit, ctx.rbac
    perm = rbac.require_permission
    any_read = Depends(rbac.require_any("ticket:read:own", "ticket:read:assigned", "ticket:read:all"))

    def load_ticket(request: Request, ticket_id: int, policy, action: str) -> dict:
        """Tiketni yuklaydi va siyosat bo'yicha tekshiradi. Ruxsat yo'q — 403 + audit (T1, T3)."""
        t = db.get("SELECT * FROM tickets WHERE id = ?", ticket_id)
        if not t:
            raise not_found("Tiket topilmadi.")
        allowed, reason = policy(request.state.user, t)
        if not allowed:
            raise rbac.deny(request, reason, target_type="ticket", target_id=t["id"], details={"action": action})
        return t

    def technicians():
        return db.all(
            "SELECT DISTINCT u.id, u.display_name AS displayName, u.email FROM users u "
            "JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id "
            "WHERE r.name IN ('technician','senior_technician') AND u.is_blocked = 0 ORDER BY u.display_name"
        )

    @r.get("/tickets/meta")
    async def meta(user=Depends(perm())):
        return {"categories": CATEGORIES, "priorities": PRIORITIES, "statuses": STATUSES}

    @r.get("/tickets")
    async def list_tickets(user=any_read, view: str = "", status: str = ""):
        where, params = P.ticket_visibility_filter(user)
        conds = [where]
        if view == "mine":
            conds.append("t.created_by = ?")
            params.append(user["id"])
        elif view == "assigned":
            conds.append("t.assignee_id = ?")
            params.append(user["id"])
        elif view == "unassigned":
            conds.append("t.assignee_id IS NULL AND t.status = 'open'")
        if status in STATUSES:
            conds.append("t.status = ?")
            params.append(status)
        rows = db.all(
            "SELECT t.id, t.title, t.category, t.priority, t.status, t.created_by, t.assignee_id, t.created_at, t.updated_at, "
            "c.display_name AS creator_name, a.display_name AS assignee_name "
            "FROM tickets t JOIN users c ON c.id = t.created_by LEFT JOIN users a ON a.id = t.assignee_id "
            f"WHERE {' AND '.join(conds)} ORDER BY t.id DESC LIMIT 200",
            *params,
        )
        return {"tickets": rows}

    @r.post("/tickets", status_code=201)
    async def create(body: TicketIn, request: Request, user=Depends(perm("ticket:create"))):
        n = now_ms()
        tid = db.run(
            "INSERT INTO tickets(title, description, category, priority, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            body.title.strip(), body.description.strip(), body.category, body.priority, user["id"], n, n,
        ).lastrowid
        audit.log(request, "ticket.created", "success", target_type="ticket", target_id=tid)
        return {"id": tid}

    @r.get("/tickets/{ticket_id}")
    async def show(ticket_id: int, request: Request, user=any_read):
        t = load_ticket(request, ticket_id, P.can_view_ticket, "view")
        creator = db.get("SELECT id, display_name AS displayName, email FROM users WHERE id = ?", t["created_by"])
        assignee = db.get("SELECT id, display_name AS displayName, email FROM users WHERE id = ?", t["assignee_id"]) if t["assignee_id"] else None
        comments = db.all(
            "SELECT c.id, c.body, c.created_at, c.author_id, u.display_name AS author_name, i.display_name AS impersonator_name "
            "FROM ticket_comments c JOIN users u ON u.id = c.author_id LEFT JOIN users i ON i.id = c.impersonator_id "
            "WHERE c.ticket_id = ? ORDER BY c.id",
            t["id"],
        )
        # UI tugmalari shu qarorlar bo'yicha ko'rsatiladi, lekin har bir POST serverda qayta tekshiriladi
        allowed = {
            "edit": P.can_edit_ticket(user, t)[0],
            "cancel": P.can_cancel_ticket(user, t)[0],
            "comment": P.can_comment_ticket(user, t)[0],
            "start": P.can_start_ticket(user, t)[0],
            "close": P.can_close_ticket(user, t)[0],
            "assign": P.can_assign_ticket(user, t)[0],
        }
        return {"ticket": t, "creator": creator, "assignee": assignee, "comments": comments, "allowed": allowed,
                "technicians": technicians() if allowed["assign"] else []}

    @r.patch("/tickets/{ticket_id}")
    async def edit(ticket_id: int, body: TicketIn, request: Request, user=Depends(perm("ticket:update:own"))):
        t = load_ticket(request, ticket_id, P.can_edit_ticket, "edit")
        db.run("UPDATE tickets SET title = ?, description = ?, category = ?, priority = ?, updated_at = ? WHERE id = ?",
               body.title.strip(), body.description.strip(), body.category, body.priority, now_ms(), t["id"])
        audit.log(request, "ticket.updated", "success", target_type="ticket", target_id=t["id"])
        return {"ok": True}

    @r.post("/tickets/{ticket_id}/cancel")
    async def cancel(ticket_id: int, request: Request, user=Depends(perm("ticket:cancel:own"))):
        t = load_ticket(request, ticket_id, P.can_cancel_ticket, "cancel")
        db.run("UPDATE tickets SET status = 'cancelled', updated_at = ? WHERE id = ?", now_ms(), t["id"])
        audit.log(request, "ticket.cancelled", "success", target_type="ticket", target_id=t["id"])
        return {"ok": True}

    @r.post("/tickets/{ticket_id}/comments", status_code=201)
    async def comment(ticket_id: int, body: CommentIn, request: Request, user=Depends(perm("ticket:comment"))):
        t = load_ticket(request, ticket_id, P.can_comment_ticket, "comment")
        imp = request.state.impersonator
        db.run("INSERT INTO ticket_comments(ticket_id, author_id, impersonator_id, body, created_at) VALUES (?, ?, ?, ?, ?)",
               t["id"], user["id"], imp["id"] if imp else None, body.body.strip(), now_ms())
        db.run("UPDATE tickets SET updated_at = ? WHERE id = ?", now_ms(), t["id"])
        audit.log(request, "ticket.commented", "success", target_type="ticket", target_id=t["id"])
        return {"ok": True}

    @r.post("/tickets/{ticket_id}/assign")
    async def assign(ticket_id: int, body: AssignIn, request: Request, user=Depends(perm("ticket:assign"))):
        t = load_ticket(request, ticket_id, P.can_assign_ticket, "assign")
        target = load_user_context(db, body.assigneeId)
        if not target or target["isBlocked"] or not P.is_assignable(target["roles"]):
            raise rbac.deny(request, "assignee_not_technician", target_type="ticket", target_id=t["id"], details={"assigneeId": body.assigneeId})
        db.run("UPDATE tickets SET assignee_id = ?, status = CASE WHEN status = 'in_progress' AND assignee_id <> ? THEN 'open' ELSE status END, "
               "updated_at = ? WHERE id = ?", target["id"], target["id"], now_ms(), t["id"])
        audit.log(request, "ticket.assigned", "success", target_type="ticket", target_id=t["id"], details={"from": t["assignee_id"], "to": target["id"]})
        return {"ok": True}

    @r.post("/tickets/{ticket_id}/start")
    async def start(ticket_id: int, request: Request, user=Depends(perm("ticket:progress"))):
        t = load_ticket(request, ticket_id, P.can_start_ticket, "start")
        db.run("UPDATE tickets SET status = 'in_progress', updated_at = ? WHERE id = ?", now_ms(), t["id"])
        audit.log(request, "ticket.started", "success", target_type="ticket", target_id=t["id"])
        return {"ok": True}

    @r.post("/tickets/{ticket_id}/close")
    async def close(ticket_id: int, body: CloseIn, request: Request, user=Depends(perm("ticket:close"))):
        """C4 — ABAC: texnik faqat o'ziga biriktirilgan tiketni yopadi."""
        t = load_ticket(request, ticket_id, P.can_close_ticket, "close")
        # Shartli UPDATE — tekshiruv va yozuv orasida tiket qayta biriktirilsa ham qoida buzilmaydi (TOCTOU)
        n = db.run(
            "UPDATE tickets SET status = 'closed', resolution = ?, closed_at = ?, closed_by = ?, updated_at = ? "
            "WHERE id = ? AND assignee_id = ? AND status IN ('open','in_progress')",
            body.resolution.strip(), now_ms(), user["id"], now_ms(), t["id"], user["id"],
        ).rowcount
        if not n:
            raise rbac.deny(request, "abac_not_assignee", target_type="ticket", target_id=t["id"], details={"action": "close"})
        audit.log(request, "ticket.closed", "success", target_type="ticket", target_id=t["id"])
        return {"ok": True}

    return r
