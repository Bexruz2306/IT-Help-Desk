'use strict';
// C5: administrator paneli — rollarni berish/olish (o'z rolini o'zgartirish taqiqlangan),
// bloklash, faol sessiyalar, audit jurnali.
// 16-variant: impersonation — admin foydalanuvchi nomidan kiradi; banner ko'rsatiladi,
// auditda ikkala ID (user_id va impersonator_id) yoziladi.
const express = require('express');
const { loadUserContext } = require('../authz/rbac');
const { ROLES } = require('../db/rbac-seed');
const { verifyPassword } = require('../security/password');
const { verifyTotp } = require('../security/totp');

const str = (v, max = 300) => (typeof v === 'string' ? v.slice(0, max) : '');
const ROLE_NAMES = new Set(ROLES.map((r) => r.name));

module.exports = function adminRoutes({ db, cfg, audit, auth, rbac, sessionStore }) {
  const r = express.Router();
  const { requirePermission, requireLogin, deny } = rbac;

  const targetUser = (req, res) => {
    const id = Number.parseInt(req.params.id, 10);
    const u = Number.isSafeInteger(id) ? loadUserContext(db, id) : null;
    if (!u) res.status(404).render('error', { title: 'Topilmadi', message: 'Foydalanuvchi topilmadi.', status: 404 });
    return u;
  };

  r.get('/admin/users', requirePermission('admin:users:read'), (req, res) => {
    const q = str(req.query.q, 100).trim();
    const users = db.all(
      `SELECT u.id, u.email, u.display_name, u.is_blocked, u.totp_enabled, u.google_sub IS NOT NULL AS google, u.email_verified,
              (SELECT GROUP_CONCAT(r.title, ', ') FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = u.id) AS roles,
              (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id) AS sessions
       FROM users u WHERE (? = '' OR u.email LIKE ? OR u.display_name LIKE ?) ORDER BY u.id`,
      q, `%${q}%`, `%${q}%`,
    );
    res.render('admin/users', { title: 'Foydalanuvchilar', users, q });
  });

  r.get('/admin/users/:id', requirePermission('admin:users:read'), (req, res) => {
    const u = targetUser(req, res);
    if (!u) return;
    res.render('admin/user', {
      title: u.email,
      u,
      ROLES,
      isSelf: u.id === req.user.id,
      sessions: sessionStore.listForUser(u.id),
      error: str(req.query.error, 200) || null,
    });
  });

  // ---- Rol berish / olish ----
  r.post('/admin/users/:id/roles', requirePermission('admin:roles:manage'), (req, res) => {
    const u = targetUser(req, res);
    if (!u) return;
    const role = str(req.body.role, 40);
    const action = req.body.action === 'revoke' ? 'revoke' : 'grant';
    // O'z rolini o'zi o'zgartira olmaydi (privilege escalation / admin o'zini qulflab qo'yishiga qarshi)
    if (u.id === req.user.id) return deny(req, res, 'self_role_change', { targetType: 'user', targetId: u.id, details: { role, action } });
    if (!ROLE_NAMES.has(role)) return res.status(400).render('error', { title: 'Xato', message: "Noma'lum rol.", status: 400 });
    if (action === 'revoke' && role === 'admin') {
      const admins = db.get("SELECT COUNT(*) AS n FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE r.name = 'admin'").n;
      if (admins <= 1) return res.redirect(303, `/admin/users/${u.id}?error=${encodeURIComponent("Oxirgi administratorni olib tashlab bo'lmaydi")}`);
    }
    if (action === 'grant') {
      db.run('INSERT OR IGNORE INTO user_roles(user_id, role_id, granted_by, granted_at) SELECT ?, id, ?, ? FROM roles WHERE name = ?', u.id, req.user.id, Date.now(), role);
    } else {
      db.run('DELETE FROM user_roles WHERE user_id = ? AND role_id = (SELECT id FROM roles WHERE name = ?)', u.id, role);
    }
    audit.log(req, action === 'grant' ? 'admin.role_granted' : 'admin.role_revoked', 'success', { targetType: 'user', targetId: u.id, details: { role } });
    return res.redirect(303, `/admin/users/${u.id}`);
  });

  // ---- Bloklash ----
  r.post('/admin/users/:id/block', requirePermission('admin:users:block'), (req, res) => {
    const u = targetUser(req, res);
    if (!u) return;
    if (u.id === req.user.id) return deny(req, res, 'self_block', { targetType: 'user', targetId: u.id });
    const block = req.body.action !== 'unblock';
    db.run('UPDATE users SET is_blocked = ? WHERE id = ?', block ? 1 : 0, u.id);
    const killed = block ? sessionStore.destroyAllForUser(u.id) : 0;
    audit.log(req, block ? 'admin.user_blocked' : 'admin.user_unblocked', 'success', { targetType: 'user', targetId: u.id, details: { sessionsRevoked: killed } });
    return res.redirect(303, `/admin/users/${u.id}`);
  });

  // ---- Sessiyalar ----
  r.get('/admin/sessions', requirePermission('admin:sessions:manage'), (req, res) => {
    const sessions = sessionStore.listAll().map((s) => {
      const data = JSON.parse(s.data);
      return { ...s, data: undefined, impersonating: data.impersonation ? data.impersonation.targetId : null };
    });
    res.render('admin/sessions', { title: 'Faol sessiyalar', sessions, currentRef: req.session.ref });
  });

  r.post('/admin/sessions/:ref/revoke', requirePermission('admin:sessions:manage'), (req, res) => {
    const ref = str(req.params.ref, 40);
    const row = db.get('SELECT user_id FROM sessions WHERE ref = ?', ref);
    if (!row) return res.redirect(303, '/admin/sessions');
    sessionStore.deleteByRef(ref);
    audit.log(req, 'admin.session_revoked', 'success', { targetType: 'session', targetId: ref, details: { ownerId: row.user_id } });
    return res.redirect(303, req.body.back === 'user' ? `/admin/users/${row.user_id}` : '/admin/sessions');
  });

  // ---- Audit jurnali ----
  r.get('/admin/audit', requirePermission('admin:audit:read'), (req, res) => {
    const filters = [];
    const params = [];
    const ev = str(req.query.event, 60).trim();
    const uid = Number.parseInt(req.query.user, 10);
    const result = str(req.query.result, 10);
    if (ev) {
      filters.push('a.event LIKE ?');
      params.push(`${ev}%`);
    }
    if (Number.isSafeInteger(uid)) {
      filters.push('(a.user_id = ? OR a.impersonator_id = ?)');
      params.push(uid, uid);
    }
    if (['success', 'failure', 'denied', 'info'].includes(result)) {
      filters.push('a.result = ?');
      params.push(result);
    }
    const rows = db.all(
      `SELECT a.*, u.email AS user_email, i.email AS impersonator_email
       FROM audit_log a LEFT JOIN users u ON u.id = a.user_id LEFT JOIN users i ON i.id = a.impersonator_id
       ${filters.length ? `WHERE ${filters.join(' AND ')}` : ''} ORDER BY a.id DESC LIMIT 300`,
      ...params,
    );
    res.render('admin/audit', { title: 'Audit jurnali', rows, chain: audit.verifyChain(), q: { event: ev, user: req.query.user || '', result } });
  });

  // ---- Impersonation (16-variant) ----
  r.get('/admin/users/:id/impersonate', requirePermission('admin:impersonate'), (req, res) => {
    const u = targetUser(req, res);
    if (!u) return;
    const me = auth.findById(req.user.id);
    res.render('admin/impersonate', { title: 'Foydalanuvchi nomidan kirish', u, needTotp: Boolean(me.totp_enabled), error: null, maxMin: cfg.impersonation.maxMs / 60000 });
  });

  r.post('/admin/users/:id/impersonate', requirePermission('admin:impersonate'), async (req, res) => {
    const u = targetUser(req, res);
    if (!u) return;
    const admin = auth.findById(req.user.id);
    const reason = str(req.body.reason, 300).trim();
    const again = (error, status = 400) =>
      res.status(status).render('admin/impersonate', { title: 'Foydalanuvchi nomidan kirish', u, needTotp: Boolean(admin.totp_enabled), error, maxMin: cfg.impersonation.maxMs / 60000 });

    if (u.id === admin.id) return deny(req, res, 'impersonate_self', { targetType: 'user', targetId: u.id });
    // Boshqa adminning nomidan kirish taqiqlanadi (huquqlarni kengaytirishga qarshi)
    if (u.roles.includes('admin')) return deny(req, res, 'impersonate_admin', { targetType: 'user', targetId: u.id });
    if (u.isBlocked) return again('Bloklangan foydalanuvchi nomidan kirib bo\'lmaydi.');
    if (reason.length < 5) return again('Sababni kiriting (kamida 5 belgi).');

    // Step-up: admin o'zini qayta tasdiqlaydi (2FA bo'lsa TOTP, aks holda parol)
    let ok = false;
    if (admin.totp_enabled) {
      const step = verifyTotp(auth.decryptSecret(admin.totp_secret_enc), str(req.body.code, 10), { lastStep: admin.totp_last_step });
      if (step !== null) {
        db.run('UPDATE users SET totp_last_step = ? WHERE id = ?', step, admin.id);
        ok = true;
      }
    } else if (admin.password_hash) {
      ok = await verifyPassword(str(req.body.password, 1024), admin.password_hash);
    }
    if (!ok) {
      audit.log(req, 'impersonation.start', 'failure', { targetType: 'user', targetId: u.id, details: { reason: 'reauth_failed' } });
      return again("Qayta tasdiqlash muvaffaqiyatsiz (parol yoki kod noto'g'ri).", 401);
    }

    // Yangi sessiya ID; sessiya egasi — admin, samarali foydalanuvchi — u
    const startedAt = Date.now();
    req.session.regenerate(admin.id, { authMethod: req.session.get('authMethod'), authAt: req.session.get('authAt'), impersonation: { targetId: u.id, startedAt, reason } });
    audit.log(req, 'impersonation.start', 'success', { userId: u.id, impersonatorId: admin.id, targetType: 'user', targetId: u.id, details: { reason } });
    return res.redirect(303, '/dashboard');
  });

  // Impersonation'ni tugatish — admin huquqlari talab qilinmaydi (samarali foydalanuvchi oddiy user)
  r.post('/impersonation/stop', requireLogin, (req, res) => {
    if (!req.impersonator) return res.redirect(303, '/dashboard');
    const target = req.user;
    const admin = req.impersonator;
    req.session.unset('impersonation');
    req.session.regenerate(admin.id, { authMethod: req.session.get('authMethod'), authAt: req.session.get('authAt') });
    audit.log(req, 'impersonation.end', 'success', { userId: target.id, impersonatorId: admin.id, targetType: 'user', targetId: target.id, details: { reason: 'manual' } });
    return res.redirect(303, `/admin/users/${target.id}`);
  });

  return r;
};
