'use strict';
// A2: parol bcrypt (cost = 12) bilan xeshlanadi. Har bir xeshda tasodifiy salt bor.
// A3: parol siyosati — kamida 10 belgi va keng tarqalgan parollar ro'yxatiga qarshi tekshiruv.
const fs = require('node:fs');
const path = require('node:path');
const bcrypt = require('bcryptjs');

const COMMON = new Set(
  fs
    .readFileSync(path.join(__dirname, 'common-passwords.txt'), 'utf8')
    .split(/\r?\n/)
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s && !s.startsWith('#')),
);

// Login vaqtida mavjud bo'lmagan foydalanuvchi uchun ham bcrypt bajariladi
// (javob vaqti bo'yicha email mavjudligini aniqlab bo'lmasligi uchun).
let dummyHash = null;
const getDummyHash = () => (dummyHash ??= bcrypt.hashSync(require('node:crypto').randomBytes(16).toString('hex'), 12));

function hashPassword(plain, cost = 12) {
  return bcrypt.hash(plain, cost);
}

async function verifyPassword(plain, hash) {
  if (typeof plain !== 'string') plain = '';
  const ok = await bcrypt.compare(plain, hash || getDummyHash());
  return ok && Boolean(hash);
}

/** Parol siyosatini tekshiradi. Xatolar ro'yxatini qaytaradi (bo'sh = parol yaroqli). */
function checkPasswordPolicy(password, { email = '', displayName = '', minLength = 10, maxBytes = 72 } = {}) {
  const errors = [];
  if (typeof password !== 'string' || password.length < minLength) {
    errors.push(`Parol kamida ${minLength} belgidan iborat bo'lishi kerak`);
    return errors;
  }
  if (Buffer.byteLength(password, 'utf8') > maxBytes) errors.push(`Parol ${maxBytes} baytdan oshmasligi kerak`);

  const lower = password.toLowerCase();
  // Oxiridagi raqam/belgilarni olib tashlab ham tekshiramiz: "password2024!" -> "password"
  const stripped = lower.replace(/[\d\W_]+$/u, '');
  const base = lower.replace(/[\d\W_]+/gu, '');
  if (COMMON.has(lower) || COMMON.has(stripped) || (base.length >= 4 && COMMON.has(base) && base.length + 4 >= lower.length)) {
    errors.push("Bu parol keng tarqalgan parollar ro'yxatida bor — boshqasini tanlang");
  }
  if (/^(.)\1+$/u.test(password)) errors.push("Parol bir xil belgilardan iborat bo'lmasligi kerak");

  const local = String(email).split('@')[0].toLowerCase();
  if (local.length >= 4 && lower.includes(local)) errors.push("Parolda email nomi bo'lmasligi kerak");
  const name = String(displayName).toLowerCase().replace(/\s+/g, '');
  if (name.length >= 4 && lower.replace(/\s+/g, '').includes(name)) errors.push("Parolda ismingiz bo'lmasligi kerak");
  return errors;
}

module.exports = { hashPassword, verifyPassword, checkPasswordPolicy };
