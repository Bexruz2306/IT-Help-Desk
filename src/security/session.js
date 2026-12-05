'use strict';
// B1–B4: server tomonidagi sessiyalar (o'z kodimizda).
//  B1  cookie: HttpOnly, Secure, SameSite=Lax, Path=/
//  B2  muvaffaqiyatli kirishdan keyin regenerate() — yangi ID (session fixation'ga qarshi)
//  B3  harakatsizlik (idle) va absolyut muddat bo'yicha tugash
//  B4  logout serverda sessiya yozuvini o'chiradi; destroyAllForUser() — barcha qurilmalardan chiqish
// Bazada sessiya ID ning o'zi emas, SHA-256 xeshi saqlanadi: baza sizib chiqsa ham cookie tiklanmaydi.
const { randomToken, sha256 } = require('./crypto-utils');

const SID_RE = /^[A-Za-z0-9_-]{43}$/;

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (!(k in out)) out[k] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function serializeCookie(name, value, { secure, sameSite, maxAge } = {}) {
  const parts = [`${name}=${value}`, 'Path=/', 'HttpOnly', `SameSite=${sameSite || 'Lax'}`];
  if (secure) parts.push('Secure');
  if (maxAge !== undefined) parts.push(`Max-Age=${maxAge}`);
  return parts.join('; ');
}

class Session {
  constructor(store, { id = null, row = null } = {}) {
    this.store = store;
    this.id = id;
    this.userId = row ? row.user_id : null;
    this.ref = row ? row.ref : null;
    this.createdAt = row ? row.created_at : null;
    this.data = row ? JSON.parse(row.data) : {};
    this.persisted = Boolean(row);
    this.dirty = false;
    this.cookieChanged = false;
    this.destroyed = false;
  }

  get(key) {
    return this.data[key];
  }

  set(key, value) {
    this.data[key] = value;
    this.dirty = true;
    if (this.destroyed) {
      // Bekor qilingan sessiya o'rniga yangi anonim sessiya ochiladi (yangi ID bilan)
      this.destroyed = false;
      this.id = null;
    }
  }

  unset(key) {
    if (key in this.data) {
      delete this.data[key];
      this.dirty = true;
    }
  }

  /** Eski sessiyani o'chiradi va yangi ID bilan yangi sessiya ochadi (B2). */
  regenerate(userId = null, data = {}) {
    if (this.persisted && this.id) this.store.deleteById(this.id);
    this.id = randomToken(32);
    this.ref = randomToken(9);
    this.userId = userId;
    this.createdAt = Date.now();
    this.data = { ...data };
    this.persisted = false;
    this.dirty = true;
    this.cookieChanged = true;
    this.destroyed = false;
  }

  /** Logout: serverdagi yozuv o'chiriladi va cookie tozalanadi (B4). */
  destroy() {
    if (this.persisted && this.id) this.store.deleteById(this.id);
    this.id = null;
    this.userId = null;
    this.data = {};
    this.persisted = false;
    this.dirty = false;
    this.destroyed = true;
    this.cookieChanged = true;
  }
}

function createSessionStore(db, cfg) {
  const store = {
    deleteById: (id) => db.run('DELETE FROM sessions WHERE id_hash = ?', sha256(id)),
    deleteByRef: (ref) => db.run('DELETE FROM sessions WHERE ref = ?', ref),
    destroyAllForUser: (userId, exceptId = null) =>
      exceptId
        ? db.run('DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?', userId, sha256(exceptId)).changes
        : db.run('DELETE FROM sessions WHERE user_id = ?', userId).changes,
    listForUser: (userId) =>
      db.all('SELECT ref, created_at, last_seen, absolute_expires, ip, user_agent FROM sessions WHERE user_id = ? ORDER BY last_seen DESC', userId),
    listAll: () =>
      db.all(
        `SELECT s.ref, s.user_id, u.email, s.created_at, s.last_seen, s.absolute_expires, s.ip, s.user_agent, s.data
         FROM sessions s JOIN users u ON u.id = s.user_id ORDER BY s.last_seen DESC`,
      ),
    purgeExpired(now = Date.now()) {
      return db.run('DELETE FROM sessions WHERE last_seen < ? OR absolute_expires < ?', now - cfg.session.idleMs, now).changes;
    },
  };

  function save(sess, req) {
    const now = Date.now();
    if (!sess.persisted) {
      db.run(
        `INSERT INTO sessions(id_hash, ref, user_id, data, created_at, last_seen, absolute_expires, ip, user_agent)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        sha256(sess.id), sess.ref, sess.userId, JSON.stringify(sess.data), sess.createdAt, now,
        sess.createdAt + cfg.session.absoluteMs, req.ip, String(req.get('user-agent') || '').slice(0, 200),
      );
      sess.persisted = true;
    } else {
      db.run('UPDATE sessions SET data = ?, user_id = ?, last_seen = ? WHERE id_hash = ?', JSON.stringify(sess.data), sess.userId, now, sha256(sess.id));
    }
    sess.dirty = false;
  }

  function middleware(audit) {
    return (req, res, next) => {
      const now = Date.now();
      const raw = parseCookies(req.headers.cookie)[cfg.cookie.name];
      let sess = new Session(store);
      req.sessionExpired = false;

      if (raw && SID_RE.test(raw)) {
        const row = db.get('SELECT * FROM sessions WHERE id_hash = ?', sha256(raw));
        if (row) {
          const idle = now - row.last_seen > cfg.session.idleMs;
          const absolute = now > row.absolute_expires;
          if (idle || absolute) {
            // B3: muddati o'tgan sessiya o'chiriladi
            db.run('DELETE FROM sessions WHERE id_hash = ?', row.id_hash);
            if (row.user_id) {
              req.sessionExpired = true;
              audit.write({ event: 'session.expired', result: 'info', userId: row.user_id, ip: req.ip, details: { reason: idle ? 'idle' : 'absolute' } });
            }
            sess.cookieChanged = true;
            sess.destroyed = true;
          } else {
            sess = new Session(store, { id: raw, row });
            // Faol foydalanuvchi sessiyasida last_seen yangilanadi (idle hisoblagichi)
            if (row.user_id) sess.dirty = true;
          }
        } else {
          // Noma'lum/bekor qilingan ID — cookie tozalanadi (B4/T7)
          sess.cookieChanged = true;
          sess.destroyed = true;
        }
      }

      req.session = sess;

      // Sarlavhalar yuborilishidan oldin sessiyani saqlash va cookie o'rnatish
      const writeHead = res.writeHead;
      res.writeHead = function patchedWriteHead(...args) {
        const s = req.session;
        if (!s.destroyed && (s.dirty || s.cookieChanged)) {
          if (!s.id) s.regenerate(s.userId, s.data);
          save(s, req);
        }
        if (s.cookieChanged) {
          const cookie = s.destroyed || !s.id
            ? serializeCookie(cfg.cookie.name, '', { ...cfg.cookie, maxAge: 0 })
            : serializeCookie(cfg.cookie.name, s.id, cfg.cookie);
          const prev = res.getHeader('Set-Cookie');
          res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
        }
        return writeHead.apply(this, args);
      };
      next();
    };
  }

  return { store, middleware };
}

module.exports = { createSessionStore, parseCookies, serializeCookie, Session };
