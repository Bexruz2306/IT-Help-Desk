'use strict';
// C1–C2: RBAC. Rollar va ruxsatlar bazada (roles, permissions, role_permissions, user_roles).
// Ruxsatlar har bir so'rovda bazadan qayta o'qiladi — rol olib tashlansa darhol kuchga kiradi.
//
// "Deny by default":
//   1) enforceAuthentication() — PUBLIC_ROUTES dan tashqari har qanday yo'l autentifikatsiya talab qiladi;
//   2) har bir himoyalangan marshrut requirePermission(...) yoki requireLogin bilan belgilanadi;
//      test/routes.test.js barcha marshrutlarda shu belgining borligini tekshiradi.

const PUBLIC_ROUTES = [
  /^\/$/,
  /^\/health$/,
  /^\/static\//,
  /^\/login$/,
  /^\/login\/2fa$/,
  /^\/register$/,
  /^\/verify-email$/,
  /^\/forgot-password$/,
  /^\/reset-password$/,
  /^\/auth\/google$/,
  /^\/auth\/google\/callback$/,
  /^\/auth\/google\/link$/,
];
const isPublic = (path) => PUBLIC_ROUTES.some((re) => re.test(path));

function loadUserContext(db, userId) {
  const u = db.get(
    'SELECT id, email, display_name, password_hash IS NOT NULL AS has_password, email_verified, google_sub, totp_enabled, is_blocked, created_at FROM users WHERE id = ?',
    userId,
  );
  if (!u) return null;
  const roles = db.all('SELECT r.name, r.title FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ? ORDER BY r.id', userId);
  const perms = db.all(
    `SELECT DISTINCT p.name FROM user_roles ur
       JOIN role_permissions rp ON rp.role_id = ur.role_id
       JOIN permissions p ON p.id = rp.permission_id
     WHERE ur.user_id = ?`,
    userId,
  );
  return {
    id: u.id,
    email: u.email,
    displayName: u.display_name,
    hasPassword: Boolean(u.has_password),
    emailVerified: Boolean(u.email_verified),
    googleLinked: Boolean(u.google_sub),
    totpEnabled: Boolean(u.totp_enabled),
    isBlocked: Boolean(u.is_blocked),
    roles: roles.map((r) => r.name),
    roleTitles: roles.map((r) => r.title),
    permissions: new Set(perms.map((p) => p.name)),
  };
}

const can = (user, perm) => Boolean(user && user.permissions.has(perm));

function createRbac({ db, audit, cfg, sessionStore }) {
  /** Sessiyadan foydalanuvchini yuklaydi; impersonation bo'lsa samarali foydalanuvchini almashtiradi. */
  function loadUser(req, res, next) {
    req.user = null;
    req.impersonator = null;
    const s = req.session;
    if (!s.userId) return next();

    const actual = loadUserContext(db, s.userId);
    if (!actual || actual.isBlocked) {
      audit.write({ event: 'session.rejected', result: 'denied', userId: s.userId, ip: req.ip, details: { reason: actual ? 'blocked' : 'deleted' } });
      s.destroy();
      return next();
    }

    const imp = s.get('impersonation');
    if (imp) {
      const target = loadUserContext(db, imp.targetId);
      const expired = Date.now() - imp.startedAt > cfg.impersonation.maxMs;
      if (!target || target.isBlocked || expired || !can(actual, 'admin:impersonate') || target.roles.includes('admin')) {
        audit.write({
          event: 'impersonation.end', result: 'info', userId: imp.targetId, impersonatorId: actual.id, ip: req.ip,
          targetType: 'user', targetId: imp.targetId, details: { reason: expired ? 'timeout' : 'no_longer_allowed' },
        });
        s.unset('impersonation');
        req.user = actual;
      } else {
        req.user = target; // ruxsatlar — foydalanuvchiniki (admin huquqlari ishlatilmaydi)
        req.impersonator = actual;
        req.impersonation = imp;
      }
    } else {
      req.user = actual;
    }
    res.locals.user = req.user;
    res.locals.impersonator = req.impersonator;
    res.locals.impersonation = req.impersonation || null;
    return next();
  }

  /** Global "deny by default": ommaviy ro'yxatda bo'lmagan yo'l — faqat autentifikatsiyadan o'tganlar uchun. */
  function enforceAuthentication(req, res, next) {
    if (isPublic(req.path) || req.user) return next();
    if (req.sessionExpired) audit.log(req, 'authz.unauthenticated', 'denied', { details: { path: req.path, reason: 'session_expired' } });
    return res.status(401).render('auth/login', {
      title: 'Kirish',
      next: req.method === 'GET' ? req.originalUrl : '',
      error: req.sessionExpired ? 'Sessiya muddati tugadi. Qayta kiring.' : 'Bu sahifani ko\'rish uchun tizimga kiring.',
      info: null,
      email: '',
    });
  }

  function deny(req, res, reason, extra = {}) {
    audit.log(req, 'authz.denied', 'denied', {
      targetType: extra.targetType,
      targetId: extra.targetId,
      details: { method: req.method, path: req.originalUrl, reason, ...(extra.details || {}) },
    });
    return res.status(403).render('error', { title: 'Ruxsat yo\'q', message: 'Sizda bu amalni bajarish uchun ruxsat yo\'q.', status: 403 });
  }

  /** Marshrut darajasidagi RBAC tekshiruvi. Barcha ko'rsatilgan ruxsatlar bo'lishi shart. */
  function requirePermission(...perms) {
    const mw = (req, res, next) => {
      if (!req.user) return enforceAuthentication(req, res, next);
      const missing = perms.filter((p) => !can(req.user, p));
      if (missing.length) return deny(req, res, 'missing_permission', { details: { required: missing } });
      return next();
    };
    mw.__authz = perms;
    return mw;
  }

  /** Faqat autentifikatsiya talab qilinadigan marshrutlar (masalan, /dashboard, /logout). */
  const requireLogin = (req, res, next) => (req.user ? next() : enforceAuthentication(req, res, next));
  requireLogin.__authz = ['authenticated'];

  /** Impersonation paytida xavfsizlik sozlamalarini (parol, 2FA, sessiyalar) o'zgartirish taqiqlanadi. */
  function forbidDuringImpersonation(req, res, next) {
    if (req.impersonator) return deny(req, res, 'not_allowed_while_impersonating');
    return next();
  }

  return { loadUser, enforceAuthentication, requirePermission, requireLogin, forbidDuringImpersonation, deny, sessionStore };
}

module.exports = { createRbac, loadUserContext, can, isPublic, PUBLIC_ROUTES };
