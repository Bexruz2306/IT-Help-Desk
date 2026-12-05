'use strict';
// T10: Open redirect'ga qarshi. "next" parametri faqat ilova ichidagi nisbiy yo'l bo'lishi mumkin.
// Tashqi manzillar (https://evil.com), protokolga nisbiy (//evil.com), backslash (/\evil.com),
// javascript: va boshqarish belgilari rad etiladi — o'rniga standart sahifa qaytariladi.

const ALLOWED_PREFIXES = ['/tickets', '/account', '/admin', '/dashboard'];

function safeNext(next, fallback = '/dashboard') {
  if (typeof next !== 'string' || next.length === 0 || next.length > 300) return fallback;
  if (!next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) return fallback;
  // eslint-disable-next-line no-control-regex
  if (/[\\\u0000-\u001f\u007f]/.test(next)) return fallback;
  let parsed;
  try {
    parsed = new URL(next, 'http://app.local');
  } catch {
    return fallback;
  }
  if (parsed.origin !== 'http://app.local') return fallback;
  // Oq ro'yxat: faqat ma'lum bo'limlarga qaytish mumkin
  if (!ALLOWED_PREFIXES.some((p) => parsed.pathname === p || parsed.pathname.startsWith(`${p}/`))) return fallback;
  return parsed.pathname + parsed.search;
}

module.exports = { safeNext };
