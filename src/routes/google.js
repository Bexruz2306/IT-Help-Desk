'use strict';
// A4–A7: Google orqali kirish (Authorization Code + PKCE) va akkauntlarni xavfsiz bog'lash.
const express = require('express');
const oidc = require('../security/google-oidc');
const { safeEqual } = require('../security/crypto-utils');
const { verifyPassword } = require('../security/password');
const { verifyTotp } = require('../security/totp');
const { safeNext } = require('../security/redirect');

const LINK_TTL = 10 * 60 * 1000;
const str = (v, max = 300) => (typeof v === 'string' ? v.slice(0, max) : '');

module.exports = function googleRoutes({ db, cfg, audit, auth, throttle, deps }) {
  const r = express.Router();
  const g = cfg.google;
  const exchangeCode = deps.exchangeCode || oidc.exchangeCode;
  const jwks = deps.jwks || oidc.createJwksClient();

  const fail = (req, res, status, reason, message) => {
    audit.log(req, 'auth.google', status === 403 || status === 400 ? 'denied' : 'failure', { details: { reason } });
    return res.status(status).render('error', { title: 'Google orqali kirish rad etildi', message, status });
  };

  // ---- 1–2-qadam: state, nonce, code_verifier yaratish va Google'ga yo'naltirish ----
  r.get('/auth/google', (req, res) => {
    if (!cfg.googleEnabled) {
      return res.status(503).render('error', { title: 'Google sozlanmagan', message: ".env faylida GOOGLE_CLIENT_ID va GOOGLE_CLIENT_SECRET ko'rsatilmagan.", status: 503 });
    }
    const mode = req.query.mode === 'link' ? 'link' : 'login';
    if (mode === 'link' && (!req.user || req.impersonator)) return res.redirect(303, '/login');
    if (mode === 'login' && req.user) return res.redirect(303, '/dashboard');

    const ar = oidc.createAuthRequest({ clientId: g.clientId, redirectUri: g.redirectUri });
    req.session.set('oauth', {
      state: ar.state,
      nonce: ar.nonce,
      codeVerifier: ar.codeVerifier,
      createdAt: Date.now(),
      mode,
      linkUserId: mode === 'link' ? req.user.id : null,
      next: safeNext(str(req.query.next)),
    });
    audit.log(req, 'auth.google_start', 'info', { details: { mode } });
    return res.redirect(303, ar.url);
  });

  // ---- 4–9-qadam: callback ----
  r.get('/auth/google/callback', async (req, res) => {
    const flow = req.session.get('oauth');
    req.session.unset('oauth'); // state/nonce/verifier bir martalik

    if (req.query.error) return fail(req, res, 400, `google_error:${str(req.query.error, 50)}`, 'Google kirishni rad etdi yoki bekor qilindi.');

    // 5-qadam: state CSRF tekshiruvi (A6). state yo'q yoki mos emas — kirish rad etiladi (T8)
    const state = str(req.query.state, 200);
    if (!flow || !state || !safeEqual(state, flow.state)) {
      return fail(req, res, 400, 'state_mismatch', "state parametri mos emas (CSRF himoyasi). Kirish jarayonini qaytadan boshlang.");
    }
    if (Date.now() - flow.createdAt > g.flowTtlMs) return fail(req, res, 400, 'flow_expired', "Kirish jarayoni muddati o'tdi. Qaytadan urinib ko'ring.");
    const code = str(req.query.code, 2048);
    if (!code) return fail(req, res, 400, 'code_missing', 'Avtorizatsiya kodi yo\'q.');

    // 6–7-qadam: code + code_verifier -> tokenlar
    let tokens;
    try {
      tokens = await exchangeCode({ code, codeVerifier: flow.codeVerifier, clientId: g.clientId, clientSecret: g.clientSecret, redirectUri: g.redirectUri });
    } catch (e) {
      return fail(req, res, 502, `token_exchange:${e.oauthError || 'error'}`, "Google bilan token almashishda xatolik.");
    }

    // 8-qadam: id_token to'liq tekshiruvi (A5)
    let claims;
    try {
      claims = await oidc.verifyIdToken(tokens.id_token, { clientId: g.clientId, nonce: flow.nonce, jwks });
    } catch (e) {
      return fail(req, res, 401, `id_token:${e.reason || 'error'}`, "Google id_token tekshiruvdan o'tmadi.");
    }

    // ---- Profil sozlamalaridan bog'lash (foydalanuvchi allaqachon kirgan) ----
    if (flow.mode === 'link') {
      if (!req.user || req.user.id !== flow.linkUserId || req.impersonator) return fail(req, res, 403, 'link_session_changed', 'Sessiya o\'zgargan.');
      const owner = db.get('SELECT id FROM users WHERE google_sub = ?', claims.sub);
      if (owner && owner.id !== req.user.id) return fail(req, res, 409, 'google_already_linked', 'Bu Google akkaunt boshqa foydalanuvchiga bog\'langan.');
      db.run('UPDATE users SET google_sub = ? WHERE id = ?', claims.sub, req.user.id);
      audit.log(req, 'account.google_linked', 'success', { details: { via: 'profile' } });
      return res.redirect(303, '/account?linked=1');
    }

    // ---- Kirish ----
    const bySub = db.get('SELECT * FROM users WHERE google_sub = ?', claims.sub);
    if (bySub) {
      if (bySub.is_blocked) return fail(req, res, 403, 'blocked', 'Akkaunt bloklangan.');
      return auth.beginLogin(req, res, bySub, 'google', flow.next);
    }

    const byEmail = auth.findByEmail(claims.email);
    if (!byEmail) {
      // Yangi foydalanuvchi: email Google tomonidan tasdiqlangan (email_verified tekshirildi)
      const id = auth.createUser({ email: claims.email, displayName: claims.name.slice(0, 80), emailVerified: true, googleSub: claims.sub });
      audit.log(req, 'auth.register', 'success', { userId: id, details: { method: 'google' } });
      return auth.beginLogin(req, res, auth.findById(id), 'google', flow.next);
    }
    if (byEmail.is_blocked) return fail(req, res, 403, 'blocked', 'Akkaunt bloklangan.');
    if (byEmail.google_sub) return fail(req, res, 409, 'email_linked_to_other_google', 'Bu email boshqa Google akkauntiga bog\'langan.');

    // ---- A7: bir xil email bilan mavjud parol akkaunti ----
    if (!byEmail.email_verified) {
      // Mahalliy akkaunt emaili tasdiqlanmagan — u boshqa shaxs tomonidan oldindan ochilgan bo'lishi mumkin
      // (pre-account takeover). Google email egaligini isbotladi: tasdiqlanmagan parol va 2FA olib tashlanadi.
      db.tx(() => {
        db.run('UPDATE users SET google_sub = ?, email_verified = 1, password_hash = NULL, totp_enabled = 0, totp_secret_enc = NULL WHERE id = ?', claims.sub, byEmail.id);
        db.run('DELETE FROM sessions WHERE user_id = ?', byEmail.id);
        db.run('DELETE FROM backup_codes WHERE user_id = ?', byEmail.id);
      });
      audit.log(req, 'account.google_linked', 'success', { userId: byEmail.id, details: { via: 'unverified_local_reset' } });
      return auth.beginLogin(req, res, auth.findById(byEmail.id), 'google', flow.next);
    }
    // Ikkala tomon ham tasdiqlangan — avtomatik bog'lanmaydi: foydalanuvchi mavjud akkaunt parolini kiritishi kerak
    req.session.set('pendingLink', { userId: byEmail.id, sub: claims.sub, email: claims.email, at: Date.now(), next: flow.next, tries: 0 });
    audit.log(req, 'account.google_link_pending', 'info', { userId: byEmail.id });
    return res.redirect(303, '/auth/google/link');
  });

  // ---- A7: bog'lashni mavjud akkaunt paroli bilan tasdiqlash ----
  const pendingLink = (req) => {
    const p = req.session.get('pendingLink');
    return p && Date.now() - p.at < LINK_TTL ? p : null;
  };

  r.get('/auth/google/link', (req, res) => {
    const p = pendingLink(req);
    if (!p) return res.redirect(303, '/login');
    const u = auth.findById(p.userId);
    return res.render('auth/link', { title: "Akkauntlarni bog'lash", email: p.email, needTotp: Boolean(u && u.totp_enabled), error: null });
  });

  r.post('/auth/google/link', async (req, res) => {
    const p = pendingLink(req);
    if (!p) return res.redirect(303, '/login');
    const u = auth.findById(p.userId);
    if (!u || u.is_blocked || u.google_sub) {
      req.session.unset('pendingLink');
      return res.redirect(303, '/login');
    }
    if (throttle.isLoginLocked(u.email, req.ip).locked) {
      req.session.unset('pendingLink');
      return res.status(429).render('error', { title: 'Bloklangan', message: "Juda ko'p urinish. Keyinroq qayta urinib ko'ring.", status: 429 });
    }
    let ok = await verifyPassword(str(req.body.password, 1024), u.password_hash);
    if (ok && u.totp_enabled) {
      const step = verifyTotp(auth.decryptSecret(u.totp_secret_enc), str(req.body.code, 10), { lastStep: u.totp_last_step });
      ok = step !== null;
      if (ok) db.run('UPDATE users SET totp_last_step = ? WHERE id = ?', step, u.id);
    }
    if (!ok) {
      throttle.loginFailed(u.email, req.ip);
      audit.log(req, 'account.google_link', 'failure', { userId: u.id, details: { reason: 'bad_credentials' } });
      return res.status(401).render('auth/link', { title: "Akkauntlarni bog'lash", email: p.email, needTotp: Boolean(u.totp_enabled), error: "Parol yoki kod noto'g'ri." });
    }
    db.run('UPDATE users SET google_sub = ? WHERE id = ?', p.sub, u.id);
    throttle.loginSucceeded(u.email);
    audit.log(req, 'account.google_linked', 'success', { userId: u.id, details: { via: 'password_confirmation' } });
    // Parol (+TOTP) va Google allaqachon tasdiqlandi — to'g'ridan-to'g'ri kirish
    return auth.finishLogin(req, res, u.id, u.totp_enabled ? 'google+password+totp' : 'google+password', p.next);
  });

  return r;
};
