'use strict';
// A9: TOTP (RFC 6238) — Google Authenticator bilan mos: HMAC-SHA1, 30 soniya, 6 raqam.
// Kutubxonasiz, o'z kodimizda amalga oshirilgan.
const crypto = require('node:crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP = 30;
const DIGITS = 6;

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error('Base32 noto\'g\'ri belgi');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** 160 bitli tasodifiy sir (RFC 4226 tavsiyasi). */
const generateSecret = () => base32Encode(crypto.randomBytes(20));

/** HOTP (RFC 4226): HMAC-SHA1(secret, counter) -> dynamic truncation -> 6 raqam. */
function hotp(secretBuf, counter, digits = DIGITS) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', secretBuf).update(msg).digest();
  const offset = h[h.length - 1] & 0x0f;
  const bin = ((h[offset] & 0x7f) << 24) | (h[offset + 1] << 16) | (h[offset + 2] << 8) | h[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

const currentStep = (now = Date.now()) => Math.floor(now / 1000 / STEP);

function totp(secretB32, now = Date.now()) {
  return hotp(base32Decode(secretB32), currentStep(now));
}

/**
 * Kodni tekshiradi (±1 qadam soat farqi uchun). Muvaffaqiyatli bo'lsa ishlatilgan qadamni qaytaradi.
 * lastStep — oxirgi qabul qilingan qadam: shu yoki undan oldingi qadamdagi kod qayta qabul qilinmaydi (replay).
 */
function verifyTotp(secretB32, code, { now = Date.now(), window = 1, lastStep = null } = {}) {
  if (!/^\d{6}$/.test(String(code || ''))) return null;
  const key = base32Decode(secretB32);
  const cur = currentStep(now);
  for (let i = -window; i <= window; i++) {
    const step = cur + i;
    if (lastStep !== null && step <= lastStep) continue;
    const expected = hotp(key, step);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(String(code)))) return step;
  }
  return null;
}

function otpauthUrl({ secret, account, issuer = 'IT Help Desk' }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const q = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: String(DIGITS), period: String(STEP) });
  return `otpauth://totp/${label}?${q}`;
}

/** Zaxira kodlar: 10 ta, har biri 10 ta base32 belgi (50 bit), "XXXXX-XXXXX" ko'rinishida. */
function generateBackupCodes(n = 10) {
  return Array.from({ length: n }, () => {
    const s = base32Encode(crypto.randomBytes(7)).slice(0, 10);
    return `${s.slice(0, 5)}-${s.slice(5)}`;
  });
}
const normalizeBackupCode = (c) => String(c || '').toUpperCase().replace(/[^A-Z2-7]/g, '');

module.exports = {
  base32Encode,
  base32Decode,
  generateSecret,
  hotp,
  totp,
  verifyTotp,
  otpauthUrl,
  generateBackupCodes,
  normalizeBackupCode,
};
