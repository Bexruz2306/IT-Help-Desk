"""C3–C4: obyekt darajasidagi tekshiruv (IDOR'ga qarshi) va ABAC qoidalari.
Har bir funksiya (allow, reason) qaytaradi — rad etish sababi auditga yoziladi.

16-variant ABAC qoidasi (formal):
  close(s, t) = has_perm(s, "ticket:close")
              ∧ t.assignee_id = s.id
              ∧ t.status ∈ {open, in_progress}
ya'ni texnik (yoki katta texnik) faqat O'ZIGA BIRIKTIRILGAN va hali yopilmagan tiketni yopadi."""
from __future__ import annotations

from .rbac import can

OK = (True, None)
ACTIVE = {"open", "in_progress"}


def no(reason: str):
    return (False, reason)


def can_view_ticket(u, t):
    if can(u, "ticket:read:all"):
        return OK
    if can(u, "ticket:read:own") and t["created_by"] == u["id"]:
        return OK
    if can(u, "ticket:read:assigned") and t["assignee_id"] == u["id"]:
        return OK
    return no("not_owner_or_assignee")


def can_edit_ticket(u, t):
    if not can(u, "ticket:update:own"):
        return no("missing_permission")
    if t["created_by"] != u["id"]:
        return no("not_owner")
    if t["status"] != "open":
        return no("ticket_not_open")
    return OK


def can_cancel_ticket(u, t):
    if not can(u, "ticket:cancel:own"):
        return no("missing_permission")
    if t["created_by"] != u["id"]:
        return no("not_owner")
    if t["status"] != "open":
        return no("ticket_not_open")
    return OK


def can_comment_ticket(u, t):
    if not can(u, "ticket:comment"):
        return no("missing_permission")
    allowed, reason = can_view_ticket(u, t)
    if not allowed:
        return no(reason)
    if t["status"] not in ACTIVE:
        return no("ticket_not_active")
    return OK


def can_start_ticket(u, t):
    if not can(u, "ticket:progress"):
        return no("missing_permission")
    if t["assignee_id"] != u["id"]:
        return no("abac_not_assignee")
    if t["status"] != "open":
        return no("ticket_not_open")
    return OK


def can_close_ticket(u, t):
    """ABAC: texnik faqat o'ziga biriktirilgan tiketni yopadi."""
    if not can(u, "ticket:close"):
        return no("missing_permission")
    if t["assignee_id"] is None or t["assignee_id"] != u["id"]:
        return no("abac_not_assignee")
    if t["status"] not in ACTIVE:
        return no("ticket_not_active")
    return OK


def can_assign_ticket(u, t):
    if not can(u, "ticket:assign"):
        return no("missing_permission")
    if t["status"] not in ACTIVE:
        return no("ticket_not_active")
    return OK


def is_assignable(roles: list[str]) -> bool:
    return "technician" in roles or "senior_technician" in roles


def ticket_visibility_filter(u) -> tuple[str, list]:
    """Ro'yxat uchun SQL filtri — foydalanuvchi faqat ko'rish huquqi bor tiketlarni oladi."""
    if can(u, "ticket:read:all"):
        return "1 = 1", []
    conds, params = [], []
    if can(u, "ticket:read:own"):
        conds.append("t.created_by = ?")
        params.append(u["id"])
    if can(u, "ticket:read:assigned"):
        conds.append("t.assignee_id = ?")
        params.append(u["id"])
    return (f"({' OR '.join(conds)})", params) if conds else ("1 = 0", [])
