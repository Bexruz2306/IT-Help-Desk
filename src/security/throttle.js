'use strict';
// A8 / T5: brute-force himoyasi.
//  - email kaliti: 5 ta ketma-ket xato -> 15 daqiqa bloklash (email mavjud bo'lmasa ham —
//    shuning uchun bloklash xabari orqali email mavjudligini aniqlab bo'lmaydi);
//  - IP kaliti: 15 daqiqada 30 ta xato -> 15 daqiqa bloklash (ko'p emailni sinab chiqishga qarshi);
//  - totp kaliti: 2FA kodini terib chiqishga qarshi.

function createThrottle(db, cfg) {
  const { maxFailures, lockMs, ipMaxFailures, windowMs } = cfg.lockout;

  function status(key, now = Date.now()) {
    const row = db.get('SELECT * FROM login_throttle WHERE key = ?', key);
    if (!row) return { locked: false, failures: 0 };
    if (row.locked_until && row.locked_until > now) return { locked: true, failures: row.failures, retryAfterMs: row.locked_until - now };
    return { locked: false, failures: row.failures };
  }

  function fail(key, limit, now = Date.now()) {
    const row = db.get('SELECT * FROM login_throttle WHERE key = ?', key);
    if (!row || now - row.first_failure > windowMs || (row.locked_until && row.locked_until <= now)) {
      const lockedUntil = limit <= 1 ? now + lockMs : null;
      db.run(
        `INSERT INTO login_throttle(key, failures, first_failure, locked_until) VALUES (?, 1, ?, ?)
         ON CONFLICT(key) DO UPDATE SET failures = 1, first_failure = excluded.first_failure, locked_until = excluded.locked_until`,
        key, now, lockedUntil,
      );
      return { failures: 1, lockedNow: Boolean(lockedUntil) };
    }
    const failures = row.failures + 1;
    const lockedUntil = failures >= limit ? now + lockMs : null;
    db.run('UPDATE login_throttle SET failures = ?, locked_until = ? WHERE key = ?', failures, lockedUntil, key);
    return { failures, lockedNow: Boolean(lockedUntil) };
  }

  const reset = (key) => db.run('DELETE FROM login_throttle WHERE key = ?', key);
  const emailKey = (email) => `email:${String(email || '').trim().toLowerCase()}`;
  const ipKey = (ip) => `ip:${ip}`;

  return {
    isLoginLocked(email, ip) {
      const e = status(emailKey(email));
      const i = status(ipKey(ip));
      return e.locked || i.locked ? { locked: true, retryAfterMs: Math.max(e.retryAfterMs || 0, i.retryAfterMs || 0) } : { locked: false };
    },
    loginFailed(email, ip) {
      const e = fail(emailKey(email), maxFailures);
      fail(ipKey(ip), ipMaxFailures);
      return e;
    },
    loginSucceeded(email) {
      reset(emailKey(email));
    },
    resetEmail: (email) => reset(emailKey(email)),
    // Umumiy kalitlar (2FA, parol tiklash so'rovlari)
    status,
    fail,
    reset,
  };
}

module.exports = { createThrottle };
