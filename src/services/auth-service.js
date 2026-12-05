'use strict';
// Autentifikatsiya bo'yicha umumiy amallar: foydalanuvchi yaratish, bir martalik tokenlar,
// kirishni yakunlash (2FA va sessiya ID ni yangilash bilan).
const { randomToken, sha256, hmac, encrypt, decrypt } = require('../security/crypto-utils');
const { generateBackupCodes, normalizeBackupCode } = require('../security/totp');
const { safeNext } = require('../security/redirect');

function createAuthService({ db, cfg, audit }) {
  function createUser({ email, displayName, passwordHash = null, emailVerified = false, googleSub = null, roles = ['user'] }) {
    return db.tx(() => {
      const now = Date.now();
      const r = db.run(
        `INSERT INTO users(email, display_name, password_hash, email_verified, google_sub, created_at, password_changed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        email.toLowerCase(), displayName, passwordHash, emailVerified ? 1 : 0, googleSub, now, passwordHash ? now : null,
      );
      const id = Number(r.lastInsertRowid);
      for (const role of roles) {
        db.run('INSERT INTO user_roles(user_id, role_id, granted_at) SELECT ?, id, ? FROM roles WHERE name = ?', id, now, role);
      }
      return id;
    });
  }

  const findByEmail = (email) => db.get('SELECT * FROM users WHERE email = ?', String(email || '').trim().toLowerCase());
  const findById = (id) => db.get('SELECT * FROM users WHERE id = ?', id);

  /** Bir martalik token (A10, email tasdiqlash). Bazada faqat SHA-256 xeshi saqlanadi. */
  function issueToken(userId, purpose, ttlMs) {
    const token = randomToken(32);
    db.tx(() => {
      // Avvalgi ishlatilmagan tokenlar bekor qilinadi — faqat eng oxirgisi amal qiladi
      db.run('UPDATE auth_tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL', Date.now(), userId, purpose);
      db.run(
        'INSERT INTO auth_tokens(user_id, purpose, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)',
        userId, purpose, sha256(token), Date.now() + ttlMs, Date.now(),
      );
    });
    return token;
  }

  /** Tokenni tekshiradi; consume=true bo'lsa ishlatilgan deb belgilaydi (atomar). */
  function checkToken(token, purpose, { consume = false } = {}) {
    if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
    const row = db.get('SELECT * FROM auth_tokens WHERE token_hash = ? AND purpose = ?', sha256(token), purpose);
    if (!row || row.used_at || row.expires_at < Date.now()) return null;
    if (consume) {
      const r = db.run('UPDATE auth_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL', Date.now(), row.id);
      if (r.changes !== 1) return null;
    }
    return row;
  }

  // ---- TOTP siri (shifrlangan) va zaxira kodlar ----
  const encryptSecret = (secret) => encrypt(cfg.appSecret, secret);
  const decryptSecret = (enc) => decrypt(cfg.appSecret, enc);
  const backupHash = (code) => hmac(cfg.appSecret, normalizeBackupCode(code));

  function replaceBackupCodes(userId) {
    const codes = generateBackupCodes(10);
    db.tx(() => {
      db.run('DELETE FROM backup_codes WHERE user_id = ?', userId);
      for (const c of codes) db.run('INSERT INTO backup_codes(user_id, code_hash) VALUES (?, ?)', userId, backupHash(c));
    });
    return codes;
  }

  function useBackupCode(userId, code) {
    if (normalizeBackupCode(code).length !== 10) return false;
    const row = db.get('SELECT id FROM backup_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL', userId, backupHash(code));
    if (!row) return false;
    return db.run('UPDATE backup_codes SET used_at = ? WHERE id = ? AND used_at IS NULL', Date.now(), row.id).changes === 1;
  }

  const remainingBackupCodes = (userId) => db.get('SELECT COUNT(*) AS n FROM backup_codes WHERE user_id = ? AND used_at IS NULL', userId).n;

  /**
   * Birinchi omil muvaffaqiyatli bo'lgandan keyin chaqiriladi (parol yoki Google).
   * 2FA yoqilgan bo'lsa — sessiya "yarim autentifikatsiya" holatiga o'tadi (userId yo'q).
   */
  function beginLogin(req, res, user, method, next) {
    if (user.totp_enabled) {
      // Sessiya ID yangilanadi, lekin foydalanuvchi hali tizimga kirmagan
      req.session.regenerate(null, { pending2fa: { userId: user.id, method, next: safeNext(next), at: Date.now(), tries: 0 } });
      audit.log(req, 'auth.first_factor', 'success', { userId: user.id, details: { method } });
      return res.redirect(303, '/login/2fa');
    }
    return finishLogin(req, res, user.id, method, next);
  }

  /** B2: muvaffaqiyatli kirishdan keyin sessiya ID har doim yangilanadi. */
  function finishLogin(req, res, userId, method, next, extra = {}) {
    req.session.regenerate(userId, { authMethod: method, authAt: Date.now() });
    audit.log(req, 'auth.login', 'success', { userId, impersonatorId: null, details: { method, ...extra } });
    return res.redirect(303, safeNext(next));
  }

  return {
    createUser,
    findByEmail,
    findById,
    issueToken,
    checkToken,
    encryptSecret,
    decryptSecret,
    replaceBackupCodes,
    useBackupCode,
    remainingBackupCodes,
    beginLogin,
    finishLogin,
  };
}

module.exports = { createAuthService };
