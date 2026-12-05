'use strict';
// Variant resursi — tiketlar. C2 (RBAC har bir endpointda), C3 (obyekt darajasida, IDOR'ga qarshi),
// C4 (ABAC: texnik faqat o'ziga biriktirilgan tiketni yopadi).
const express = require('express');
const P = require('../authz/policies');
const { loadUserContext } = require('../authz/rbac');

const CATEGORIES = { hardware: 'Qurilma', software: 'Dastur', network: 'Tarmoq', access: 'Kirish huquqi', other: 'Boshqa' };
const PRIORITIES = { low: 'Past', medium: "O'rta", high: 'Yuqori', critical: 'Kritik' };
const STATUSES = { open: 'Ochiq', in_progress: 'Jarayonda', closed: 'Yopilgan', cancelled: 'Bekor qilingan' };
const str = (v, max = 300) => (typeof v === 'string' ? v.slice(0, max) : '');

module.exports = function ticketRoutes({ db, audit, rbac }) {
  const r = express.Router();
  const { requirePermission, deny } = rbac;

  // Ro'yxatdagi har bir rol uchun ko'rish ruxsatlaridan kamida bittasi bo'lishi kerak
  const anyRead = (req, res, next) => {
    if (['ticket:read:own', 'ticket:read:assigned', 'ticket:read:all'].some((p) => req.user.permissions.has(p))) return next();
    return deny(req, res, 'missing_permission', { details: { required: ['ticket:read:*'] } });
  };
  const readGuard = [requirePermission(), anyRead];

  /** Tiketni yuklaydi va siyosat bo'yicha tekshiradi. Ruxsat yo'q bo'lsa 403 + audit (T1, T3). */
  function loadTicket(req, res, policy, action) {
    const id = Number.parseInt(req.params.id, 10);
    const t = Number.isSafeInteger(id) ? db.get('SELECT * FROM tickets WHERE id = ?', id) : null;
    if (!t) {
      res.status(404).render('error', { title: 'Topilmadi', message: 'Tiket topilmadi.', status: 404 });
      return null;
    }
    const decision = policy(req.user, t);
    if (!decision.allow) {
      deny(req, res, decision.reason, { targetType: 'ticket', targetId: t.id, details: { action } });
      return null;
    }
    return t;
  }

  const technicians = () =>
    db.all(
      `SELECT DISTINCT u.id, u.display_name, u.email FROM users u
       JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
       WHERE r.name IN ('technician','senior_technician') AND u.is_blocked = 0 ORDER BY u.display_name`,
    );

  r.get('/tickets', ...readGuard, (req, res) => {
    const f = P.ticketVisibilityFilter(req.user);
    const where = [f.where];
    const params = [...f.params];
    const view = str(req.query.view, 20);
    if (view === 'mine') {
      where.push('t.created_by = ?');
      params.push(req.user.id);
    } else if (view === 'assigned') {
      where.push('t.assignee_id = ?');
      params.push(req.user.id);
    } else if (view === 'unassigned') {
      where.push("t.assignee_id IS NULL AND t.status = 'open'");
    }
    if (STATUSES[req.query.status]) {
      where.push('t.status = ?');
      params.push(req.query.status);
    }
    const tickets = db.all(
      `SELECT t.*, c.display_name AS creator_name, a.display_name AS assignee_name
       FROM tickets t JOIN users c ON c.id = t.created_by LEFT JOIN users a ON a.id = t.assignee_id
       WHERE ${where.join(' AND ')} ORDER BY t.id DESC LIMIT 200`,
      ...params,
    );
    res.render('tickets/list', { title: 'Tiketlar', tickets, view, status: req.query.status || '', STATUSES, PRIORITIES, CATEGORIES });
  });

  r.get('/tickets/new', requirePermission('ticket:create'), (req, res) => {
    res.render('tickets/new', { title: 'Yangi tiket', errors: [], form: {}, CATEGORIES, PRIORITIES });
  });

  function validate(body) {
    // Mass assignment'ga qarshi: faqat ma'lum maydonlar olinadi (status, assignee_id, created_by e'tiborsiz)
    const form = {
      title: str(body.title, 150).trim(),
      description: str(body.description, 5000).trim(),
      category: str(body.category, 20),
      priority: str(body.priority, 20),
    };
    const errors = [];
    if (form.title.length < 5) errors.push('Sarlavha kamida 5 belgi');
    if (form.description.length < 10) errors.push('Tavsif kamida 10 belgi');
    if (!CATEGORIES[form.category]) errors.push('Kategoriya noto\'g\'ri');
    if (!PRIORITIES[form.priority]) errors.push('Muhimlik darajasi noto\'g\'ri');
    return { form, errors };
  }

  r.post('/tickets', requirePermission('ticket:create'), (req, res) => {
    const { form, errors } = validate(req.body);
    if (errors.length) return res.status(400).render('tickets/new', { title: 'Yangi tiket', errors, form, CATEGORIES, PRIORITIES });
    const now = Date.now();
    const id = Number(
      db.run(
        'INSERT INTO tickets(title, description, category, priority, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        form.title, form.description, form.category, form.priority, req.user.id, now, now,
      ).lastInsertRowid,
    );
    audit.log(req, 'ticket.created', 'success', { targetType: 'ticket', targetId: id });
    return res.redirect(303, `/tickets/${id}`);
  });

  r.get('/tickets/:id', ...readGuard, (req, res) => {
    const t = loadTicket(req, res, P.canViewTicket, 'view');
    if (!t) return;
    const creator = db.get('SELECT id, display_name, email FROM users WHERE id = ?', t.created_by);
    const assignee = t.assignee_id ? db.get('SELECT id, display_name, email FROM users WHERE id = ?', t.assignee_id) : null;
    const comments = db.all(
      `SELECT c.*, u.display_name AS author_name, i.display_name AS impersonator_name
       FROM ticket_comments c JOIN users u ON u.id = c.author_id LEFT JOIN users i ON i.id = c.impersonator_id
       WHERE c.ticket_id = ? ORDER BY c.id`,
      t.id,
    );
    const u = req.user;
    // UI'da tugmalar shu qarorlar bo'yicha ko'rsatiladi, lekin har bir POST serverda qayta tekshiriladi
    const allowed = {
      edit: P.canEditTicket(u, t).allow,
      cancel: P.canCancelTicket(u, t).allow,
      comment: P.canCommentTicket(u, t).allow,
      start: P.canStartTicket(u, t).allow,
      close: P.canCloseTicket(u, t).allow,
      assign: P.canAssignTicket(u, t).allow,
    };
    res.render('tickets/show', {
      title: `Tiket #${t.id}`, t, creator, assignee, comments, allowed,
      technicians: allowed.assign ? technicians() : [], STATUSES, PRIORITIES, CATEGORIES,
    });
  });

  r.post('/tickets/:id/edit', requirePermission('ticket:update:own'), (req, res) => {
    const t = loadTicket(req, res, P.canEditTicket, 'edit');
    if (!t) return;
    const { form, errors } = validate(req.body);
    if (errors.length) return res.status(400).render('error', { title: 'Xato', message: errors.join('; '), status: 400 });
    db.run('UPDATE tickets SET title = ?, description = ?, category = ?, priority = ?, updated_at = ? WHERE id = ?', form.title, form.description, form.category, form.priority, Date.now(), t.id);
    audit.log(req, 'ticket.updated', 'success', { targetType: 'ticket', targetId: t.id });
    return res.redirect(303, `/tickets/${t.id}`);
  });

  r.post('/tickets/:id/cancel', requirePermission('ticket:cancel:own'), (req, res) => {
    const t = loadTicket(req, res, P.canCancelTicket, 'cancel');
    if (!t) return;
    db.run("UPDATE tickets SET status = 'cancelled', updated_at = ? WHERE id = ?", Date.now(), t.id);
    audit.log(req, 'ticket.cancelled', 'success', { targetType: 'ticket', targetId: t.id });
    return res.redirect(303, `/tickets/${t.id}`);
  });

  r.post('/tickets/:id/comments', requirePermission('ticket:comment'), (req, res) => {
    const t = loadTicket(req, res, P.canCommentTicket, 'comment');
    if (!t) return;
    const body = str(req.body.body, 3000).trim();
    if (!body) return res.redirect(303, `/tickets/${t.id}`);
    db.run(
      'INSERT INTO ticket_comments(ticket_id, author_id, impersonator_id, body, created_at) VALUES (?, ?, ?, ?, ?)',
      t.id, req.user.id, req.impersonator ? req.impersonator.id : null, body, Date.now(),
    );
    db.run('UPDATE tickets SET updated_at = ? WHERE id = ?', Date.now(), t.id);
    audit.log(req, 'ticket.commented', 'success', { targetType: 'ticket', targetId: t.id });
    return res.redirect(303, `/tickets/${t.id}`);
  });

  r.post('/tickets/:id/assign', requirePermission('ticket:assign'), (req, res) => {
    const t = loadTicket(req, res, P.canAssignTicket, 'assign');
    if (!t) return;
    const assigneeId = Number.parseInt(req.body.assigneeId, 10);
    const target = Number.isSafeInteger(assigneeId) ? loadUserContext(db, assigneeId) : null;
    if (!target || target.isBlocked || !P.isAssignable(target.roles)) {
      return deny(req, res, 'assignee_not_technician', { targetType: 'ticket', targetId: t.id, details: { assigneeId: req.body.assigneeId } });
    }
    db.run("UPDATE tickets SET assignee_id = ?, status = CASE WHEN status = 'in_progress' AND assignee_id <> ? THEN 'open' ELSE status END, updated_at = ? WHERE id = ?", target.id, target.id, Date.now(), t.id);
    audit.log(req, 'ticket.assigned', 'success', { targetType: 'ticket', targetId: t.id, details: { from: t.assignee_id, to: target.id } });
    return res.redirect(303, `/tickets/${t.id}`);
  });

  r.post('/tickets/:id/start', requirePermission('ticket:progress'), (req, res) => {
    const t = loadTicket(req, res, P.canStartTicket, 'start');
    if (!t) return;
    db.run("UPDATE tickets SET status = 'in_progress', updated_at = ? WHERE id = ?", Date.now(), t.id);
    audit.log(req, 'ticket.started', 'success', { targetType: 'ticket', targetId: t.id });
    return res.redirect(303, `/tickets/${t.id}`);
  });

  // C4 — ABAC: texnik faqat o'ziga biriktirilgan tiketni yopadi
  r.post('/tickets/:id/close', requirePermission('ticket:close'), (req, res) => {
    const t = loadTicket(req, res, P.canCloseTicket, 'close');
    if (!t) return;
    const resolution = str(req.body.resolution, 2000).trim();
    if (resolution.length < 3) return res.status(400).render('error', { title: 'Xato', message: 'Yechim tavsifini kiriting.', status: 400 });
    // Shartli UPDATE — tekshiruv va yozuv orasida tiket qayta biriktirilsa ham qoida buzilmaydi
    const n = db.run(
      "UPDATE tickets SET status = 'closed', resolution = ?, closed_at = ?, closed_by = ?, updated_at = ? WHERE id = ? AND assignee_id = ? AND status IN ('open','in_progress')",
      resolution, Date.now(), req.user.id, Date.now(), t.id, req.user.id,
    ).changes;
    if (!n) return deny(req, res, 'abac_not_assignee', { targetType: 'ticket', targetId: t.id, details: { action: 'close' } });
    audit.log(req, 'ticket.closed', 'success', { targetType: 'ticket', targetId: t.id });
    return res.redirect(303, `/tickets/${t.id}`);
  });

  return r;
};
