'use strict';
// Modul darajasidagi testlar: TOTP (RFC 6238 vektorlari), parol siyosati, safeNext, redact, id_token tekshiruvi.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const totpMod = require('../src/security/totp');
const { checkPasswordPolicy, hashPassword, verifyPassword } = require('../src/security/password');
const { safeNext } = require('../src/security/redirect');
const { redact } = require('../src/audit/audit');
const { verifyIdToken, createPkcePair } = require('../src/security/google-oidc');
const { sha256b64url, encrypt, decrypt } = require('../src/security/crypto-utils');
const h = require('./helpers');

describe('TOTP (RFC 6238 / RFC 4226)', () => {
  const secret = totpMod.base32Encode(Buffer.from('12345678901234567890'));

  it('RFC 4226 HOTP test vektorlari', () => {
    const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
    expected.forEach((code, i) => assert.equal(totpMod.hotp(Buffer.from('12345678901234567890'), i), code));
  });

  it('RFC 6238 vektorlari (SHA1, oxirgi 6 raqam)', () => {
    assert.equal(totpMod.totp(secret, 59 * 1000), '287082');
    assert.equal(totpMod.totp(secret, 1111111109 * 1000), '081804');
    assert.equal(totpMod.totp(secret, 1234567890 * 1000), '005924');
  });

  it('±1 qadam qabul qilinadi, replay rad etiladi', () => {
    const now = 1_700_000_000_000;
    const code = totpMod.totp(secret, now - 30_000);
    const step = totpMod.verifyTotp(secret, code, { now });
    assert.ok(step);
    assert.equal(totpMod.verifyTotp(secret, code, { now, lastStep: step }), null);
    assert.equal(totpMod.verifyTotp(secret, totpMod.totp(secret, now - 120_000), { now }), null);
  });

  it('base32 qaytma o\'zgartirish va zaxira kodlar formati', () => {
    const buf = Buffer.from('salom dunyo!');
    assert.deepEqual(totpMod.base32Decode(totpMod.base32Encode(buf)), buf);
    const codes = totpMod.generateBackupCodes();
    assert.equal(new Set(codes).size, 10);
    codes.forEach((c) => assert.match(c, /^[A-Z2-7]{5}-[A-Z2-7]{5}$/));
  });
});

describe('Parol (A2–A3)', () => {
  it('bcrypt cost 12, salt har safar har xil', async () => {
    const a = await hashPassword('Juda-Kuchli-Parol-1', 12);
    const b = await hashPassword('Juda-Kuchli-Parol-1', 12);
    assert.match(a, /^\$2[aby]\$12\$/);
    assert.notEqual(a, b);
    assert.ok(await verifyPassword('Juda-Kuchli-Parol-1', a));
    assert.ok(!(await verifyPassword('juda-kuchli-parol-1', a)));
    assert.ok(!(await verifyPassword('x', null)));
  });

  it('siyosat', () => {
    assert.ok(checkPasswordPolicy('Qisqa-1').length);
    assert.ok(checkPasswordPolicy('qwertyuiop').length);
    assert.ok(checkPasswordPolicy('Password2024!').length);
    assert.ok(checkPasswordPolicy('Toshkent2026').length);
    assert.ok(checkPasswordPolicy('aaaaaaaaaaaa').length);
    assert.ok(checkPasswordPolicy('alisher.valiyev-2026', { email: 'alisher.valiyev@mail.uz' }).length);
    assert.deepEqual(checkPasswordPolicy('Mustahkam-Ot-Yugurdi-7'), []);
  });
});

describe('safeNext (T10)', () => {
  const cases = {
    '/tickets/5': '/tickets/5',
    '/tickets?view=mine': '/tickets?view=mine',
    'https://evil.com': '/dashboard',
    '//evil.com': '/dashboard',
    '/\\evil.com': '/dashboard',
    '/tickets/../../evil': '/dashboard',
    'javascript:alert(1)': '/dashboard',
    '/logout': '/dashboard',
    '': '/dashboard',
  };
  for (const [input, out] of Object.entries(cases)) it(JSON.stringify(input), () => assert.equal(safeNext(input), out));
});

describe('Audit redact (D2)', () => {
  it('maxfiy maydonlar olib tashlanadi', () => {
    const r = redact({ email: 'a@b.uz', password: 'x', nested: { refresh_token: 'y', code: '123456', ok: 1 }, client_secret: 'z' });
    assert.deepEqual(r, { email: 'a@b.uz', password: '[REDACTED]', nested: { refresh_token: '[REDACTED]', code: '[REDACTED]', ok: 1 }, client_secret: '[REDACTED]' });
  });
});

describe('Kriptografiya yordamchilari', () => {
  it('PKCE: challenge = BASE64URL(SHA256(verifier))', () => {
    const p = createPkcePair();
    assert.match(p.verifier, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(p.challenge, sha256b64url(p.verifier));
    assert.equal(p.method, 'S256');
  });

  it('AES-256-GCM: shifrlash/ochish, o\'zgartirilgan matn rad etiladi', () => {
    const key = 'k'.repeat(64);
    const enc = encrypt(key, 'JBSWY3DPEHPK3PXP');
    assert.equal(decrypt(key, enc), 'JBSWY3DPEHPK3PXP');
    const parts = enc.split('.');
    parts[3] = Buffer.from('AAAAAAAAAAAAAAAA').toString('base64url');
    assert.throws(() => decrypt(key, parts.join('.')));
    assert.throws(() => decrypt('boshqa-kalit'.repeat(6), enc));
  });
});

describe('verifyIdToken (A5)', () => {
  const opts = { clientId: h.CLIENT_ID, nonce: 'n-1', jwks: h.fakeJwks };
  const good = () => h.signIdToken(h.googleClaims({ nonce: 'n-1' }));

  it("yaroqli token qabul qilinadi", async () => {
    const c = await verifyIdToken(good(), opts);
    assert.equal(c.sub, '1234567890');
    assert.equal(c.emailVerified, true);
  });

  const bad = {
    alg_not_allowed: () => h.signIdToken(h.googleClaims({ nonce: 'n-1' }), { header: { alg: 'HS256' } }),
    unknown_kid: () => h.signIdToken(h.googleClaims({ nonce: 'n-1' }), { header: { kid: 'boshqa' } }),
    bad_iss: () => h.signIdToken(h.googleClaims({ nonce: 'n-1', iss: 'https://accounts.evil.com' })),
    bad_aud: () => h.signIdToken(h.googleClaims({ nonce: 'n-1', aud: 'x', azp: 'x' })),
    bad_azp: () => h.signIdToken(h.googleClaims({ nonce: 'n-1', azp: 'other' })),
    expired: () => h.signIdToken(h.googleClaims({ nonce: 'n-1', exp: Math.floor(Date.now() / 1000) - 120 })),
    iat_in_future: () => h.signIdToken(h.googleClaims({ nonce: 'n-1', iat: Math.floor(Date.now() / 1000) + 3600 })),
    bad_nonce: () => h.signIdToken(h.googleClaims({ nonce: 'n-2' })),
    email_not_verified: () => h.signIdToken(h.googleClaims({ nonce: 'n-1', email_verified: false })),
    malformed: () => 'abc.def',
    bad_signature: () => {
      const [x, y, s] = good().split('.');
      return `${x}.${y}.${s.slice(0, -4)}AAAA`;
    },
  };
  for (const [reason, make] of Object.entries(bad)) {
    it(`${reason} rad etiladi`, async () => {
      await assert.rejects(verifyIdToken(make(), opts), (e) => e.reason === reason);
    });
  }
});
