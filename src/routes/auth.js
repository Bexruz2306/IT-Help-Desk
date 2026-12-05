'use strict';
// A1 ro'yxatdan o'tish/kirish, A3 parol siyosati, A8 brute-force, A9 2FA bosqichi,
// A10 parolni tiklash, B2 sessiya ID yangilanishi, B4 logout.
const express = require('express');
const { hashPassword, verifyPassword, checkPasswordPolicy } = require('../security/password');
const { verifyTotp } = require('../security/totp');
const { safeNext } = require('../security/redirect');

const EMAIL_RE = /^[^\s@<>()[\],;:"]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;
const PENDING_2FA_TTL = 5 * 60 * 1000;
const str = (v, max = 300) => (typeof v === 'string' ? v.slice(0, max) : '');

module.exports = function authRoutes({ db, cfg, audit, throttle, mailer, auth, rbac, sessionStore }) {
  const r = express.Router();
  const { requireLogin } = rbac;

  // ---------------- Kirish (A1) ----------------
  r.get('/login', (req, res) => {
    if (req.user) return res.redirect(303, '/dashboard');
    res.render('auth/login', {
      title: 'Kirish',
      next: str(req.query.next),
      error: null,
      info: req.query.reset ? 'Parol yangilandi. Yangi parol bilan kiring.' : req.query.verified ? 'Email tasdiqlandi. Endi kirishingiz mumkin.' : null,
      email: '',
    });
  });

  r.post('/login', async (req, res) => {
    const email = str(req.body.email, 254).trim().toLowerCase();
    const password = str(req.body.password, 1024);
    const next = str(req.body.next);
    const render = (status, error) => res.status(status).render('auth/login', { title: 'Kirish', next, error, info: null, email });

    // A8: bloklangan bo'lsa parol umuman tekshirilmaydi
    const lock = throttle.isLoginLocked(email, req.ip);
    if (lock.locked) {
      audit.log(req, 'auth.login', 'denied', { userId: null, details: { email, reason: 'locked' } });
      const min = Math.ceil(lock.retryAfterMs / 60000);
      return render(429, `Juda ko'p muvaffaqiyatsiz urinish. ${min} daqiqadan so'ng qayta urinib ko'ring.`);
    }

    const user = auth.findByEmail(email);
    const ok = await verifyPassword(password, user ? user.password_hash : null); // foydalanuvchi bo'lmasa ham bcrypt bajariladi
    if (!ok) {
      const f = throttle.loginFailed(email, req.ip);
      audit.log(req, 'auth.login', 'failure', { userId: user ? user.id : null, details: { email, reason: 'bad_credentials', failures: f.failures } });
      if (f.lockedNow) audit.log(req, 'auth.lockout', 'denied', { userId: user ? user.id : null, details: { email, minutes: cfg.lockout.lockMs / 60000 } });
      return render(401, "Email yoki parol noto'g'ri.");
    }
    if (user.is_blocked) {
      audit.log(req, 'auth.login', 'denied', { userId: user.id, details: { reason: 'blocked' } });
      return render(403, 'Akkaunt administrator tomonidan bloklangan.');
    }
    if (!user.email_verified) {
      audit.log(req, 'auth.login', 'denied', { userId: user.id, details: { reason: 'email_not_verified' } });
      return render(403, 'Email hali tasdiqlanmagan. Pochtangizdagi havolani oching.');
    }
    throttle.loginSucceeded(email);
    return auth.beginLogin(req, res, user, 'password', next);
  });

  // ---------------- 2FA bosqichi (A9) ----------------
  const pending = (req) => {
    const p = req.session.get('pending2fa');
    if (!p || Date.now() - p.at > PENDING_2FA_TTL) return null;
    return p;
  };

  r.get('/login/2fa', (req, res) => {
    if (!pending(req)) return res.redirect(303, '/login');
    res.render('auth/2fa', { title: 'Ikki faktorli tasdiqlash', error: null });
  });

  r.post('/login/2fa', (req, res) => {
    const p = pending(req);
    if (!p) return res.redirect(303, '/login');
    const user = auth.findById(p.userId);
    if (!user || user.is_blocked || !user.totp_enabled) {
      req.session.unset('pending2fa');
      return res.redirect(303, '/login');
    }
    const code = str(req.body.code, 32).replace(/\s+/g, '');
    let method = null;
    if (/^\d{6}$/.test(code)) {
      const step = verifyTotp(auth.decryptSecret(user.totp_secret_enc), code, { lastStep: user.totp_last_step });
      if (step !== null) {
        db.run('UPDATE users SET totp_last_step = ? WHERE id = ?', step, user.id);
        method = 'totp';
      }
    } else if (auth.useBackupCode(user.id, code)) {
      method = 'backup_code';
    }

    if (!method) {
      p.tries += 1;
      audit.log(req, 'auth.2fa', 'failure', { userId: user.id, details: { tries: p.tries } });
      if (p.tries >= cfg.lockout.maxFailures) {
        req.session.unset('pending2fa');
        throttle.fail(`email:${user.email}`, 1); // akkaunt 15 daqiqaga bloklanadi
        audit.log(req, 'auth.lockout', 'denied', { userId: user.id, details: { reason: '2fa_failures' } });
        return res.status(429).render('auth/login', { title: 'Kirish', next: '', error: "Juda ko'p noto'g'ri kod. Akkaunt vaqtincha bloklandi.", info: null, email: '' });
      }
      req.session.set('pending2fa', p);
      return res.status(401).render('auth/2fa', { title: 'Ikki faktorli tasdiqlash', error: "Kod noto'g'ri yoki eskirgan." });
    }
    audit.log(req, 'auth.2fa', 'success', { userId: user.id, details: { method } });
    return auth.finishLogin(req, res, user.id, `${p.method}+${method}`, p.next, { remainingBackupCodes: method === 'backup_code' ? auth.remainingBackupCodes(user.id) : undefined });
  });

  // ---------------- Ro'yxatdan o'tish (A1, A3) ----------------
  r.get('/register', (req, res) => {
    if (req.user) return res.redirect(303, '/dashboard');
    res.render('auth/register', { title: "Ro'yxatdan o'tish", errors: [], form: {} });
  });

  r.post('/register', async (req, res) => {
    const form = { email: str(req.body.email, 254).trim().toLowerCase(), displayName: str(req.body.displayName, 80).trim() };
    const password = str(req.body.password, 1024);
    const errors = [];
    if (!EMAIL_RE.test(form.email)) errors.push("Email manzili noto'g'ri");
    if (form.displayName.length < 2) errors.push('Ism kamida 2 belgidan iborat bo\'lsin');
    if (password !== str(req.body.password2, 1024)) errors.push('Parollar mos emas');
    errors.push(...checkPasswordPolicy(password, { email: form.email, displayName: form.displayName, minLength: cfg.password.minLength, maxBytes: cfg.password.maxBytes }));
    if (errors.length) return res.status(400).render('auth/register', { title: "Ro'yxatdan o'tish", errors, form });

    const existing = auth.findByEmail(form.email);
    if (existing) {
      // Email mavjudligi oshkor qilinmaydi: javob bir xil, egasiga ogohlantirish xati yuboriladi
      await mailer.send({
        to: existing.email,
        subject: "IT Help Desk: ro'yxatdan o'tishga urinish",
        text: `Kimdir sizning emailingiz bilan ro'yxatdan o'tishga urindi. Agar bu siz bo'lsangiz, ${cfg.baseUrl}/forgot-password orqali parolni tiklang.`,
      });
      audit.log(req, 'auth.register', 'failure', { userId: existing.id, details: { reason: 'email_exists' } });
    } else {
      const passwordHash = await hashPassword(password, cfg.password.bcryptCost);
      const id = auth.createUser({ email: form.email, displayName: form.displayName, passwordHash });
      const token = auth.issueToken(id, 'verify', cfg.tokens.verifyTtlMs);
      await mailer.send({
        to: form.email,
        subject: 'IT Help Desk: emailni tasdiqlang',
        text: `Emailingizni tasdiqlash uchun havolani oching (24 soat amal qiladi):\n${cfg.baseUrl}/verify-email?token=${token}`,
      });
      audit.log(req, 'auth.register', 'success', { userId: id, targetType: 'user', targetId: id });
    }
    return res.render('message', {
      title: 'Emailni tasdiqlang',
      message: "Agar bu email bilan ro'yxatdan o'tish mumkin bo'lsa, tasdiqlash havolasi yuborildi. Pochtangizni tekshiring.",
      devHint: !cfg.mail.host,
    });
  });

  r.get('/verify-email', (req, res) => {
    const row = auth.checkToken(str(req.query.token, 100), 'verify', { consume: true });
    if (!row) {
      audit.log(req, 'auth.verify_email', 'failure', { details: { reason: 'invalid_or_expired' } });
      return res.status(400).render('error', { title: 'Havola yaroqsiz', message: 'Tasdiqlash havolasi yaroqsiz yoki muddati o\'tgan.', status: 400 });
    }
    db.run('UPDATE users SET email_verified = 1 WHERE id = ?', row.user_id);
    audit.log(req, 'auth.verify_email', 'success', { userId: row.user_id });
    return res.redirect(303, '/login?verified=1');
  });

  // ---------------- Parolni tiklash (A10) ----------------
  r.get('/forgot-password', (req, res) => res.render('auth/forgot', { title: 'Parolni tiklash', sent: false }));

  r.post('/forgot-password', async (req, res) => {
    const email = str(req.body.email, 254).trim().toLowerCase();
    // So'rovlar soni cheklanadi (pochta bombardimoniga qarshi), lekin javob har doim bir xil
    const key = `reset:${email}`;
    const st = throttle.status(key);
    const user = EMAIL_RE.test(email) ? auth.findByEmail(email) : null;
    if (!st.locked) throttle.fail(key, 3);
    if (user && !user.is_blocked && !st.locked) {
      const token = auth.issueToken(user.id, 'reset', cfg.tokens.resetTtlMs);
      await mailer.send({
        to: user.email,
        subject: 'IT Help Desk: parolni tiklash',
        text: `Parolni tiklash uchun havola (15 daqiqa amal qiladi, bir marta ishlatiladi):\n${cfg.baseUrl}/reset-password?token=${token}\n\nAgar bu so'rovni siz yubormagan bo'lsangiz, xatni e'tiborsiz qoldiring.`,
      });
      audit.log(req, 'auth.reset_requested', 'success', { userId: user.id });
    } else {
      audit.log(req, 'auth.reset_requested', 'info', { details: { email, reason: user ? 'throttled_or_blocked' : 'unknown_email' } });
    }
    // Email mavjudligini oshkor qilmaydigan bir xil javob
    return res.render('auth/forgot', { title: 'Parolni tiklash', sent: true, devHint: !cfg.mail.host });
  });

  r.get('/reset-password', (req, res) => {
    const token = str(req.query.token, 100);
    res.set('Referrer-Policy', 'no-referrer'); // token Referer orqali sizib chiqmasligi uchun
    if (!auth.checkToken(token, 'reset')) {
      return res.status(400).render('error', { title: 'Havola yaroqsiz', message: "Parolni tiklash havolasi yaroqsiz, ishlatilgan yoki muddati o'tgan (15 daqiqa).", status: 400 });
    }
    return res.render('auth/reset', { title: 'Yangi parol', token, errors: [] });
  });

  r.post('/reset-password', async (req, res) => {
    const token = str(req.body.token, 100);
    const password = str(req.body.password, 1024);
    const row = auth.checkToken(token, 'reset');
    if (!row) {
      audit.log(req, 'auth.reset_password', 'failure', { details: { reason: 'invalid_or_expired' } });
      return res.status(400).render('error', { title: 'Havola yaroqsiz', message: "Parolni tiklash havolasi yaroqsiz, ishlatilgan yoki muddati o'tgan.", status: 400 });
    }
    const user = auth.findById(row.user_id);
    const errors = checkPasswordPolicy(password, { email: user.email, displayName: user.display_name, minLength: cfg.password.minLength, maxBytes: cfg.password.maxBytes });
    if (password !== str(req.body.password2, 1024)) errors.push('Parollar mos emas');
    if (errors.length) return res.status(400).render('auth/reset', { title: 'Yangi parol', token, errors });

    if (!auth.checkToken(token, 'reset', { consume: true })) return res.status(400).render('error', { title: 'Havola yaroqsiz', message: 'Havola allaqachon ishlatilgan.', status: 400 });
    const hash = await hashPassword(password, cfg.password.bcryptCost);
    // Email orqali tiklash = email egaligi isbotlandi, shuning uchun email tasdiqlangan deb belgilanadi
    db.run('UPDATE users SET password_hash = ?, password_changed_at = ?, email_verified = 1 WHERE id = ?', hash, Date.now(), user.id);
    const killed = sessionStore.destroyAllForUser(user.id); // barcha eski sessiyalar bekor qilinadi
    throttle.resetEmail(user.email);
    audit.log(req, 'auth.reset_password', 'success', { userId: user.id, details: { sessionsRevoked: killed } });
    return res.redirect(303, '/login?reset=1');
  });

  // ---------------- Chiqish (B4) ----------------
  r.post('/logout', requireLogin, (req, res) => {
    audit.log(req, 'auth.logout', 'success', { userId: req.impersonator ? req.impersonator.id : req.user.id, impersonatorId: null, details: { wasImpersonating: req.impersonator ? req.user.id : undefined } });
    req.session.destroy(); // serverdagi yozuv o'chiriladi, eski cookie endi ishlamaydi
    return res.redirect(303, '/login');
  });

  r.get('/', (req, res) => res.redirect(303, req.user ? '/dashboard' : '/login'));
  r.get('/health', (req, res) => res.json({ ok: true }));
  r.get('/dashboard', requireLogin, (req, res) => {
    const counts = db.get(
      `SELECT
         SUM(created_by = ? AND status IN ('open','in_progress')) AS myOpen,
         SUM(assignee_id = ? AND status IN ('open','in_progress')) AS assignedOpen,
         SUM(assignee_id IS NULL AND status = 'open') AS unassigned
       FROM tickets`,
      req.user.id, req.user.id,
    );
    res.render('dashboard', { title: 'Bosh sahifa', counts, safeNext });
  });

  return r;
};
