'use strict';
// T11: CSRF himoyasi — "synchronizer token" + Origin tekshiruvi + SameSite=Lax cookie.
// Holatni o'zgartiruvchi har bir so'rov (POST/PUT/PATCH/DELETE) sessiyadagi token bilan
// mos keladigan _csrf maydonini (yoki X-CSRF-Token sarlavhasini) yuborishi shart.
const { randomToken, safeEqual } = require('./crypto-utils');

const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function getCsrfToken(req) {
  let t = req.session.get('csrf');
  if (!t) {
    t = randomToken(32);
    req.session.set('csrf', t);
  }
  return t;
}

function csrfProtection(cfg, audit) {
  const allowedOrigin = new URL(cfg.baseUrl).origin;
  return (req, res, next) => {
    res.locals.csrfToken = () => getCsrfToken(req);
    if (!UNSAFE.has(req.method)) return next();

    // 1) Origin/Referer boshqa saytdan bo'lsa — rad etiladi
    const origin = req.get('origin') || (req.get('referer') ? safeOrigin(req.get('referer')) : null);
    if (origin && origin !== 'null' && origin !== allowedOrigin) {
      return reject(req, res, audit, 'origin_mismatch', { origin });
    }
    // 2) Sinxronlashtiruvchi token
    const sent = (req.body && req.body._csrf) || req.get('x-csrf-token');
    const expected = req.session.get('csrf');
    if (!expected || !sent || !safeEqual(String(sent), expected)) {
      return reject(req, res, audit, 'token_mismatch');
    }
    return next();
  };
}

function safeOrigin(url) {
  try {
    return new URL(url).origin;
  } catch {
    return 'invalid';
  }
}

function reject(req, res, audit, reason, details = {}) {
  audit.log(req, 'csrf.rejected', 'denied', { details: { reason, path: req.path, ...details } });
  res.status(403).render('error', {
    title: 'So\'rov rad etildi',
    message: "Xavfsizlik tokeni noto'g'ri yoki eskirgan (CSRF). Sahifani yangilab, qayta urinib ko'ring.",
    status: 403,
  });
}

module.exports = { csrfProtection, getCsrfToken };
