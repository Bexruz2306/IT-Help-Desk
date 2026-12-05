'use strict';
// C3–C4: obyekt darajasidagi tekshiruv (IDOR'ga qarshi) va ABAC qoidalari.
// Har bir funksiya { allow, reason } qaytaradi — rad etish sababi auditga yoziladi.
//
// 16-variant ABAC qoidasi (formal):
//   close(s, t) = has_perm(s, "ticket:close")
//               ∧ t.assignee_id = s.id
//               ∧ t.status ∈ {open, in_progress}
// ya'ni texnik (yoki katta texnik) faqat O'ZIGA BIRIKTIRILGAN va hali yopilmagan tiketni yopadi.
const { can } = require('./rbac');

const ok = { allow: true, reason: null };
const no = (reason) => ({ allow: false, reason });
const ACTIVE = new Set(['open', 'in_progress']);

function canViewTicket(user, t) {
  if (can(user, 'ticket:read:all')) return ok;
  if (can(user, 'ticket:read:own') && t.created_by === user.id) return ok;
  if (can(user, 'ticket:read:assigned') && t.assignee_id === user.id) return ok;
  return no('not_owner_or_assignee');
}

function canEditTicket(user, t) {
  if (!can(user, 'ticket:update:own')) return no('missing_permission');
  if (t.created_by !== user.id) return no('not_owner');
  if (t.status !== 'open') return no('ticket_not_open');
  return ok;
}

function canCancelTicket(user, t) {
  if (!can(user, 'ticket:cancel:own')) return no('missing_permission');
  if (t.created_by !== user.id) return no('not_owner');
  if (t.status !== 'open') return no('ticket_not_open');
  return ok;
}

function canCommentTicket(user, t) {
  if (!can(user, 'ticket:comment')) return no('missing_permission');
  const v = canViewTicket(user, t);
  if (!v.allow) return v;
  if (!ACTIVE.has(t.status)) return no('ticket_not_active');
  return ok;
}

function canStartTicket(user, t) {
  if (!can(user, 'ticket:progress')) return no('missing_permission');
  if (t.assignee_id !== user.id) return no('abac_not_assignee');
  if (t.status !== 'open') return no('ticket_not_open');
  return ok;
}

/** ABAC: texnik faqat o'ziga biriktirilgan tiketni yopadi. */
function canCloseTicket(user, t) {
  if (!can(user, 'ticket:close')) return no('missing_permission');
  if (t.assignee_id == null || t.assignee_id !== user.id) return no('abac_not_assignee');
  if (!ACTIVE.has(t.status)) return no('ticket_not_active');
  return ok;
}

function canAssignTicket(user, t) {
  if (!can(user, 'ticket:assign')) return no('missing_permission');
  if (!ACTIVE.has(t.status)) return no('ticket_not_active');
  return ok;
}

/** Faqat texnik yoki katta texnik roliga ega foydalanuvchiga biriktirish mumkin. */
const isAssignable = (roles) => roles.includes('technician') || roles.includes('senior_technician');

/** Ro'yxat uchun SQL filtri — foydalanuvchi faqat ko'rish huquqi bor tiketlarni oladi. */
function ticketVisibilityFilter(user) {
  if (can(user, 'ticket:read:all')) return { where: '1 = 1', params: [] };
  const conds = [];
  const params = [];
  if (can(user, 'ticket:read:own')) {
    conds.push('t.created_by = ?');
    params.push(user.id);
  }
  if (can(user, 'ticket:read:assigned')) {
    conds.push('t.assignee_id = ?');
    params.push(user.id);
  }
  return conds.length ? { where: `(${conds.join(' OR ')})`, params } : { where: '1 = 0', params: [] };
}

module.exports = {
  canViewTicket,
  canEditTicket,
  canCancelTicket,
  canCommentTicket,
  canStartTicket,
  canCloseTicket,
  canAssignTicket,
  isAssignable,
  ticketVisibilityFilter,
};
