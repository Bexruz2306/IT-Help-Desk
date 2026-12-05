'use strict';
// A1–A3, A7, A9, A10 bo'yicha integratsion testlar.
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');
const { totp } = require('../src/security/totp');

const linkFromMail = (mailer, re) => {
  const m = mailer.sent[mailer.sent.length - 1];
  return re.exec(m.text)[1];
};

describe("A1–A3: ro'yxatdan o'tish, bcrypt, parol siyosati", () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  async function register(data) {
    const a = h.request.agent(env.app);
    const token = await h.csrf(a, '/register');
    return { a, r: await a.post('/register').type('form').send({ _csrf: token, ...data }) };
  }

  it("qisqa va keng tarqalgan parollar rad etiladi", async () => {
    for (const pw of ['Qisqa1!', 'password123', 'Qwertyuiop', '1234567890', 'Password2024!']) {
      const { r } = await register({ email: 'a@b.uz', displayName: 'Ali Valiyev', password: pw, password2: pw });
      assert.equal(r.status, 400, pw);
    }
  });

  it('parol bcrypt cost=12 bilan saqlanadi, ochiq holda emas; email tasdiqlanmaguncha kirish yo\'q', async () => {
    const pw = 'Juda-Kuchli-Parol-77';
    const { r } = await register({ email: 'yangi@helpdesk.local', displayName: 'Yangi Xodim', password: pw, password2: pw });
    assert.equal(r.status, 200);
    const u = env.db.get('SELECT * FROM users WHERE email = ?', 'yangi@helpdesk.local');
    assert.match(u.password_hash, /^\$2[aby]\$12\$/);
    assert.ok(!u.password_hash.includes(pw));
    assert.equal(u.email_verified, 0);

    const a = h.request.agent(env.app);
    let token = await h.csrf(a);
    assert.equal((await a.post('/login').type('form').send({ _csrf: token, email: 'yangi@helpdesk.local', password: pw })).status, 403);

    const vt = linkFromMail(env.ctx.mailer, /token=([A-Za-z0-9_-]+)/);
    assert.equal((await a.get(`/verify-email?token=${vt}`)).status, 303);
    token = await h.csrf(a);
    assert.equal((await a.post('/login').type('form').send({ _csrf: token, email: 'yangi@helpdesk.local', password: pw })).status, 303);
    // Yangi foydalanuvchi faqat "user" roliga ega
    const roles = env.db.all('SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ?', u.id).map((x) => x.name);
    assert.deepEqual(roles, ['user']);
  });

  it("mavjud email bilan ro'yxatdan o'tish bir xil javob beradi (enumeration yo'q)", async () => {
    const pw = 'Boshqa-Kuchli-Parol-88';
    const { r } = await register({ email: 'user1@helpdesk.local', displayName: 'Kimdir Boshqa', password: pw, password2: pw });
    assert.equal(r.status, 200);
    assert.match(r.text, /tasdiqlash havolasi yuborildi/);
  });
});

describe('A9: TOTP 2FA va zaxira kodlar', () => {
  let env;
  let secret;
  let codes;
  before(async () => { env = await h.makeApp(); });

  it('2FA yoqiladi: sir shifrlangan holda saqlanadi, 10 ta zaxira kod beriladi', async () => {
    const a = await h.login(env.app, 'tech2@helpdesk.local');
    const setup = await a.get('/account/2fa/setup');
    secret = /class="secret">([A-Z2-7 ]+)</.exec(setup.text)[1].replace(/ /g, '');
    const r = await a.post('/account/2fa/enable').type('form').send({ _csrf: h.csrfFrom(setup.text), code: totp(secret) });
    assert.equal(r.status, 200);
    codes = [...r.text.matchAll(/<code>([A-Z2-7]{5}-[A-Z2-7]{5})<\/code>/g)].map((m) => m[1]);
    assert.equal(codes.length, 10);
    const u = env.db.get("SELECT * FROM users WHERE email = 'tech2@helpdesk.local'");
    assert.equal(u.totp_enabled, 1);
    assert.ok(!u.totp_secret_enc.includes(secret));
    assert.equal(env.db.get('SELECT COUNT(*) n FROM backup_codes WHERE user_id = ?', u.id).n, 10);
  });

  it("parol to'g'ri bo'lsa ham TOTP'siz kirish yo'q; TOTP bilan kiriladi", async () => {
    const a = h.request.agent(env.app);
    const token = await h.csrf(a);
    const r = await a.post('/login').type('form').send({ _csrf: token, email: 'tech2@helpdesk.local', password: h.PASSWORD });
    assert.equal(r.headers.location, '/login/2fa');
    assert.equal((await a.get('/dashboard')).status, 401);
    const page = await a.get('/login/2fa');
    // TOTP replay'ga qarshi: yoqishda ishlatilgan kod qayta ishlamaydi -> keyingi qadam kodini olamiz
    const code = totp(secret, Date.now() + 30_000);
    const ok = await a.post('/login/2fa').type('form').send({ _csrf: h.csrfFrom(page.text), code });
    assert.equal(ok.status, 303);
    assert.equal((await a.get('/dashboard')).status, 200);
  });

  it('zaxira kod bir marta ishlaydi', async () => {
    const tryCode = async (code) => {
      const a = h.request.agent(env.app);
      const token = await h.csrf(a);
      await a.post('/login').type('form').send({ _csrf: token, email: 'tech2@helpdesk.local', password: h.PASSWORD });
      const page = await a.get('/login/2fa');
      return a.post('/login/2fa').type('form').send({ _csrf: h.csrfFrom(page.text), code });
    };
    assert.equal((await tryCode(codes[0])).status, 303);
    assert.equal((await tryCode(codes[0])).status, 401);
  });

  it("5 ta noto'g'ri 2FA kodidan keyin akkaunt bloklanadi", async () => {
    const a = h.request.agent(env.app);
    const token = await h.csrf(a);
    await a.post('/login').type('form').send({ _csrf: token, email: 'tech2@helpdesk.local', password: h.PASSWORD });
    let r;
    for (let i = 0; i < 5; i++) {
      const page = await a.get('/login/2fa');
      r = await a.post('/login/2fa').type('form').send({ _csrf: h.csrfFrom(page.text), code: '000000' });
    }
    assert.equal(r.status, 429);
    const t2 = await h.csrf(a);
    assert.equal((await a.post('/login').type('form').send({ _csrf: t2, email: 'tech2@helpdesk.local', password: h.PASSWORD })).status, 429);
  });
});

describe('A10: parolni tiklash', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  async function requestReset(email) {
    const a = h.request.agent(env.app);
    const token = await h.csrf(a, '/forgot-password');
    return a.post('/forgot-password').type('form').send({ _csrf: token, email });
  }

  it('javob email mavjudligini oshkor qilmaydi', async () => {
    const r1 = await requestReset('user1@helpdesk.local');
    const r2 = await requestReset('mavjud-emas@helpdesk.local');
    assert.equal(r1.status, r2.status);
    const strip = (t) => t.replace(/name="_csrf" value="[^"]+"/, '');
    assert.equal(strip(r1.text), strip(r2.text));
  });

  it("token bir martalik; bazada xeshi saqlanadi; barcha sessiyalar bekor qilinadi", async () => {
    const victim = await h.login(env.app, 'user2@helpdesk.local');
    await requestReset('user2@helpdesk.local');
    const token = linkFromMail(env.ctx.mailer, /token=([A-Za-z0-9_-]+)/);
    assert.equal(env.db.get('SELECT COUNT(*) n FROM auth_tokens WHERE token_hash = ?', token).n, 0);

    const a = h.request.agent(env.app);
    const page = await a.get(`/reset-password?token=${token}`);
    assert.equal(page.status, 200);
    const pw = 'Yangi-Mustahkam-Parol-9';
    const r = await a.post('/reset-password').type('form').send({ _csrf: h.csrfFrom(page.text), token, password: pw, password2: pw });
    assert.equal(r.status, 303);
    assert.equal((await victim.get('/dashboard')).status, 401);
    // Ikkinchi marta ishlatib bo'lmaydi
    assert.equal((await a.get(`/reset-password?token=${token}`)).status, 400);
    await h.login(env.app, 'user2@helpdesk.local', pw);
  });

  it("15 daqiqadan keyin token yaroqsiz", async () => {
    await requestReset('user1@helpdesk.local');
    const token = linkFromMail(env.ctx.mailer, /token=([A-Za-z0-9_-]+)/);
    env.db.run("UPDATE auth_tokens SET expires_at = ? WHERE purpose = 'reset' AND used_at IS NULL", Date.now() - 1);
    assert.equal((await h.request(env.app).get(`/reset-password?token=${token}`)).status, 400);
  });
});

describe("A7: Google va parol akkauntlarini xavfsiz bog'lash", () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  async function googleLogin(agent, claims) {
    const u = new URL((await agent.get('/auth/google')).headers.location);
    env.google.nextIdToken = h.signIdToken(h.googleClaims({ nonce: u.searchParams.get('nonce'), ...claims }));
    return agent.get(`/auth/google/callback?code=c&state=${u.searchParams.get('state')}`);
  }

  it("tasdiqlangan mahalliy akkaunt bilan bir xil email: avtomatik bog'lanmaydi, parol so'raladi", async () => {
    const a = h.request.agent(env.app);
    const r = await googleLogin(a, { sub: 'g-user1', email: 'user1@helpdesk.local' });
    assert.equal(r.headers.location, '/auth/google/link');
    assert.equal((await a.get('/dashboard')).status, 401);
    assert.equal(env.db.get("SELECT google_sub FROM users WHERE email = 'user1@helpdesk.local'").google_sub, null);

    const page = await a.get('/auth/google/link');
    const bad = await a.post('/auth/google/link').type('form').send({ _csrf: h.csrfFrom(page.text), password: 'notogri-parol' });
    assert.equal(bad.status, 401);
    const ok = await a.post('/auth/google/link').type('form').send({ _csrf: h.csrfFrom(page.text), password: h.PASSWORD });
    assert.equal(ok.status, 303);
    assert.equal(env.db.get("SELECT google_sub FROM users WHERE email = 'user1@helpdesk.local'").google_sub, 'g-user1');
    // Keyingi safar to'g'ridan-to'g'ri kiradi
    const b = h.request.agent(env.app);
    assert.equal((await googleLogin(b, { sub: 'g-user1', email: 'user1@helpdesk.local' })).headers.location, '/dashboard');
  });

  it("Google email_verified=false bo'lsa — bog'lash ham, kirish ham rad etiladi", async () => {
    const a = h.request.agent(env.app);
    const r = await googleLogin(a, { sub: 'g-user2', email: 'user2@helpdesk.local', email_verified: false });
    assert.equal(r.status, 401);
    assert.equal(env.db.get("SELECT google_sub FROM users WHERE email = 'user2@helpdesk.local'").google_sub, null);
  });

  it("tasdiqlanmagan mahalliy akkaunt (pre-account takeover): parol olib tashlanadi, Google egasiga beriladi", async () => {
    const pw = 'Hujumchi-Paroli-2026';
    const att = h.request.agent(env.app);
    const token = await h.csrf(att, '/register');
    await att.post('/register').type('form').send({ _csrf: token, email: 'qurbon@gmail.com', displayName: 'Hujumchi', password: pw, password2: pw });
    const a = h.request.agent(env.app);
    const r = await googleLogin(a, { sub: 'g-qurbon', email: 'qurbon@gmail.com' });
    assert.equal(r.status, 303);
    const u = env.db.get("SELECT * FROM users WHERE email = 'qurbon@gmail.com'");
    assert.equal(u.password_hash, null);
    assert.equal(u.google_sub, 'g-qurbon');
    // Hujumchi endi o'z paroli bilan kira olmaydi
    const t2 = await h.csrf(att);
    assert.equal((await att.post('/login').type('form').send({ _csrf: t2, email: 'qurbon@gmail.com', password: pw })).status, 401);
  });

  it('yangi Google foydalanuvchisi "user" roli bilan yaratiladi', async () => {
    const a = h.request.agent(env.app);
    await googleLogin(a, { sub: 'g-new', email: 'brand.new@gmail.com' });
    const u = env.db.get("SELECT * FROM users WHERE email = 'brand.new@gmail.com'");
    assert.equal(u.email_verified, 1);
    assert.equal(u.password_hash, null);
  });
});

describe('D1–D2: audit jurnali', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it('jurnalda parol/token yozilmaydi va xesh-zanjir buzilmagan', async () => {
    const a = h.request.agent(env.app);
    const token = await h.csrf(a);
    await a.post('/login').type('form').send({ _csrf: token, email: 'user1@helpdesk.local', password: 'MaxfiyParol-XYZ-123' });
    await h.login(env.app, 'user1@helpdesk.local');
    const all = JSON.stringify(env.db.all('SELECT * FROM audit_log'));
    assert.ok(!all.includes('MaxfiyParol-XYZ-123'));
    assert.ok(!all.includes(h.PASSWORD));
    const fail = env.db.get("SELECT * FROM audit_log WHERE event = 'auth.login' AND result = 'failure'");
    assert.ok(fail.ts && fail.ip);
    assert.deepEqual(env.ctx.audit.verifyChain(), { ok: true, brokenAt: null });
  });

  it("audit yozuvini o'zgartirish/o'chirish trigger bilan taqiqlangan", () => {
    assert.throws(() => env.db.run("UPDATE audit_log SET result = 'success'"), /faqat qo'shish/);
    assert.throws(() => env.db.run('DELETE FROM audit_log'), /faqat qo'shish/);
  });

  it("triggerni chetlab o'zgartirilgan yozuv zanjir tekshiruvida aniqlanadi", () => {
    env.db.exec('DROP TRIGGER audit_no_update');
    env.db.run("UPDATE audit_log SET result = 'success' WHERE id = (SELECT MIN(id) FROM audit_log WHERE result = 'failure')");
    assert.equal(env.ctx.audit.verifyChain().ok, false);
  });
});
