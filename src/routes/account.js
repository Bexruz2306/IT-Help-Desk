'use strict';
// Foydalanuvchining o'z hisobi: profil (T4 mass assignment himoyasi), parol, TOTP 2FA (A9),
// sessiyalar va "barcha qurilmalardan chiqish" (B4), Google'ni bog'lash/uzish.
const express = require('express');
const QRCode = require('qrcode');
const { hashPassword, verifyPassword, checkPasswordPolicy } = require('../security/password');
const { generateSecret, verifyTotp, otpauthUrl } = require('../security/totp');

const str = (v, max = 300) => (typeof v === 'string' ? v.slice(0, max) : '');

module.exports = function accountRoutes({ db, cfg, audit, auth, rbac, sessionStore }) {
  const r = express.Router();
  const { requirePermission, forbidDuringImpersonation, deny } = rbac;
  const manage = requirePermission('account:manage');

  const page = (req, res, extra = {}, status = 200) =>
    res.status(status).render('account/index', {
      title: 'Mening hisobim',
      notice: null,
      errors: [],
      backupLeft: auth.remainingBackupCodes(req.user.id),
      linked: req.query.linked === '1',
      ...extra,
    });

  r.get('/account', manage, (req, res) => page(req, res));

  // T4: faqat oq ro'yxatdagi maydon (display_name) yangilanadi. role, email, is_admin va h.k. e'tiborsiz.
  r.post('/account/profile', manage, (req, res) => {
    const displayName = str(req.body.displayName, 80).trim();
    if (displayName.length < 2) return page(req, res, { errors: ["Ism kamida 2 belgidan iborat bo'lsin"] }, 400);
    const ignored = Object.keys(req.body).filter((k) => !['displayName', '_csrf'].includes(k));
    db.run('UPDATE users SET display_name = ? WHERE id = ?', displayName, req.user.id);
    audit.log(req, 'account.profile_updated', 'success', { details: ignored.length ? { ignoredFields: ignored } : undefined });
    req.user.displayName = displayName;
    return page(req, res, { notice: 'Profil yangilandi.' });
  });

  r.post('/account/password', manage, forbidDuringImpersonation, async (req, res) => {
    const u = auth.findById(req.user.id);
    const current = str(req.body.currentPassword, 1024);
    const password = str(req.body.password, 1024);
    if (u.password_hash && !(await verifyPassword(current, u.password_hash))) {
      audit.log(req, 'account.password_change', 'failure', { details: { reason: 'bad_current_password' } });
      return page(req, res, { errors: ["Joriy parol noto'g'ri"] }, 400);
    }
    const errors = checkPasswordPolicy(password, { email: u.email, displayName: u.display_name, minLength: cfg.password.minLength, maxBytes: cfg.password.maxBytes });
    if (password !== str(req.body.password2, 1024)) errors.push('Parollar mos emas');
    if (errors.length) return page(req, res, { errors }, 400);
    db.run('UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?', await hashPassword(password, cfg.password.bcryptCost), Date.now(), u.id);
    // Boshqa qurilmalardagi sessiyalar bekor qilinadi, joriy sessiya ID yangilanadi
    const killed = sessionStore.destroyAllForUser(u.id, req.session.id);
    req.session.regenerate(u.id, { authMethod: req.session.get('authMethod'), authAt: Date.now() });
    audit.log(req, 'account.password_change', 'success', { details: { otherSessionsRevoked: killed } });
    req.user.hasPassword = true;
    return page(req, res, { notice: "Parol o'zgartirildi. Boshqa qurilmalardagi sessiyalar yopildi." });
  });

  // ---------------- TOTP 2FA (A9) ----------------
  r.get('/account/2fa/setup', manage, forbidDuringImpersonation, async (req, res) => {
    if (req.user.totpEnabled) return res.redirect(303, '/account');
    // Sir avval sessiyada saqlanadi; foydalanuvchi to'g'ri kod kiritgandan keyingina bazaga yoziladi
    let secret = req.session.get('totpSetup');
    if (!secret) {
      secret = generateSecret();
      req.session.set('totpSetup', secret);
    }
    const url = otpauthUrl({ secret, account: req.user.email });
    const qr = await QRCode.toDataURL(url, { margin: 1, width: 220 });
    return res.render('account/2fa-setup', { title: '2FA ni yoqish', secret, qr, error: null });
  });

  r.post('/account/2fa/enable', manage, forbidDuringImpersonation, async (req, res) => {
    const secret = req.session.get('totpSetup');
    if (!secret || req.user.totpEnabled) return res.redirect(303, '/account');
    const step = verifyTotp(secret, str(req.body.code, 10));
    if (step === null) {
      const qr = await QRCode.toDataURL(otpauthUrl({ secret, account: req.user.email }), { margin: 1, width: 220 });
      return res.status(400).render('account/2fa-setup', { title: '2FA ni yoqish', secret, qr, error: "Kod noto'g'ri. Telefoningizdagi vaqt to'g'riligini tekshiring." });
    }
    db.run('UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, totp_last_step = ? WHERE id = ?', auth.encryptSecret(secret), step, req.user.id);
    req.session.unset('totpSetup');
    const codes = auth.replaceBackupCodes(req.user.id);
    audit.log(req, 'account.2fa_enabled', 'success');
    return res.render('account/backup-codes', { title: 'Zaxira kodlar', codes });
  });

  const checkSecondFactor = async (req) => {
    const u = auth.findById(req.user.id);
    const code = str(req.body.code, 20);
    const step = u.totp_enabled ? verifyTotp(auth.decryptSecret(u.totp_secret_enc), code, { lastStep: u.totp_last_step }) : null;
    if (step !== null) {
      db.run('UPDATE users SET totp_last_step = ? WHERE id = ?', step, u.id);
      return true;
    }
    return false;
  };

  r.post('/account/2fa/disable', manage, forbidDuringImpersonation, async (req, res) => {
    if (!(await checkSecondFactor(req))) {
      audit.log(req, 'account.2fa_disabled', 'failure', { details: { reason: 'bad_code' } });
      return page(req, res, { errors: ["2FA kodi noto'g'ri"] }, 400);
    }
    db.tx(() => {
      db.run('UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = NULL WHERE id = ?', req.user.id);
      db.run('DELETE FROM backup_codes WHERE user_id = ?', req.user.id);
    });
    audit.log(req, 'account.2fa_disabled', 'success');
    req.user.totpEnabled = false;
    return page(req, res, { notice: "2FA o'chirildi." });
  });

  r.post('/account/2fa/backup-codes', manage, forbidDuringImpersonation, async (req, res) => {
    if (!(await checkSecondFactor(req))) return page(req, res, { errors: ["2FA kodi noto'g'ri"] }, 400);
    const codes = auth.replaceBackupCodes(req.user.id);
    audit.log(req, 'account.backup_codes_regenerated', 'success');
    return res.render('account/backup-codes', { title: 'Zaxira kodlar', codes });
  });

  // ---------------- Google akkauntini uzish ----------------
  r.post('/account/google/unlink', manage, forbidDuringImpersonation, (req, res) => {
    if (!req.user.hasPassword) return page(req, res, { errors: ["Avval parol o'rnating — aks holda akkauntga kirish imkoni qolmaydi."] }, 400);
    db.run('UPDATE users SET google_sub = NULL WHERE id = ?', req.user.id);
    audit.log(req, 'account.google_unlinked', 'success');
    req.user.googleLinked = false;
    return page(req, res, { notice: 'Google akkaunt uzildi.' });
  });

  // ---------------- Sessiyalar (B4) ----------------
  r.get('/account/sessions', manage, (req, res) => {
    res.render('account/sessions', { title: 'Faol sessiyalar', sessions: sessionStore.listForUser(req.session.userId), currentRef: req.session.ref, idleMs: cfg.session.idleMs });
  });

  r.post('/account/sessions/:ref/revoke', manage, forbidDuringImpersonation, (req, res) => {
    const ref = str(req.params.ref, 40);
    // Obyekt darajasidagi tekshiruv: faqat o'z sessiyasi (WHERE user_id = ?)
    const n = db.run('DELETE FROM sessions WHERE ref = ? AND user_id = ?', ref, req.user.id).changes;
    if (!n) return deny(req, res, 'session_not_owned', { targetType: 'session', targetId: ref });
    audit.log(req, 'session.revoked', 'success', { targetType: 'session', targetId: ref });
    if (ref === req.session.ref) {
      req.session.destroy();
      return res.redirect(303, '/login');
    }
    return res.redirect(303, '/account/sessions');
  });

  r.post('/account/sessions/revoke-all', manage, forbidDuringImpersonation, (req, res) => {
    const n = sessionStore.destroyAllForUser(req.user.id);
    audit.log(req, 'session.revoked_all', 'success', { details: { count: n } });
    req.session.destroy();
    return res.redirect(303, '/login');
  });

  // ---------------- O'z faoliyati (shu jumladan admin impersonation qaydlari) ----------------
  r.get('/account/activity', manage, (req, res) => {
    const rows = db.all(
      `SELECT a.*, u.email AS impersonator_email FROM audit_log a LEFT JOIN users u ON u.id = a.impersonator_id
       WHERE a.user_id = ? ORDER BY a.id DESC LIMIT 100`,
      req.user.id,
    );
    res.render('account/activity', { title: 'Mening faoliyatim', rows });
  });

  return r;
};
