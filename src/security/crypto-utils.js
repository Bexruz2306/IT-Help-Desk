'use strict';
const crypto = require('node:crypto');

/** Kriptografik tasodifiy token (base64url). 32 bayt = 256 bit entropiya. */
const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const sha256b64url = (s) => crypto.createHash('sha256').update(s).digest('base64url');
const hmac = (key, s) => crypto.createHmac('sha256', key).update(s).digest('hex');

/** Vaqt bo'yicha barqaror solishtirish (timing attack'ga qarshi). */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb) && a.length === b.length;
}

/** AES-256-GCM: TOTP sirini bazada shifrlangan holda saqlash uchun. */
function deriveKey(appSecret, label) {
  return crypto.createHash('sha256').update(`${label}:${appSecret}`).digest();
}

function encrypt(appSecret, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(appSecret, 'totp'), iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), ct.toString('base64url')].join('.');
}

function decrypt(appSecret, payload) {
  const [v, iv, tag, ct] = String(payload).split('.');
  if (v !== 'v1') throw new Error('Noma\'lum shifr formati');
  const d = crypto.createDecipheriv('aes-256-gcm', deriveKey(appSecret, 'totp'), Buffer.from(iv, 'base64url'));
  d.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([d.update(Buffer.from(ct, 'base64url')), d.final()]).toString('utf8');
}

module.exports = { randomToken, sha256, sha256b64url, hmac, safeEqual, encrypt, decrypt };
