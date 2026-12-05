'use strict';
// Xavfsizlik testlari T1–T12 (topshiriqning 4-bo'limi) — faqat o'z tizimimizga nisbatan, localhost/in-memory.
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');

const U = { admin: 'admin@helpdesk.local', senior: 'senior@helpdesk.local', tech1: 'tech1@helpdesk.local', tech2: 'tech2@helpdesk.local', user1: 'user1@helpdesk.local', user2: 'user2@helpdesk.local' };
// Seed tiketlari: #1 user1->tech1, #2 user1->tech2 (in_progress), #3 user2 biriktirilmagan, #4 user2->tech1

describe('T1 — IDOR: boshqa foydalanuvchi tiketini id orqali ochish', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it('user2 user1 ning #1 tiketini ocha olmaydi (403) va audit yoziladi', async () => {
    const a = await h.login(env.app, U.user2);
    const r = await a.get('/tickets/1');
    assert.equal(r.status, 403);
    const log = h.lastAudit(env.db, 'authz.denied');
    assert.equal(log.target_id, '1');
    assert.equal(log.user_id, env.ids[U.user2]);
  });

  it("user2 o'z tiketini (#3) ochadi (200)", async () => {
    const a = await h.login(env.app, U.user2);
    assert.equal((await a.get('/tickets/3')).status, 200);
  });

  it("ro'yxatda faqat ruxsat etilgan tiketlar chiqadi", async () => {
    const a = await h.login(env.app, U.user2);
    const r = await a.get('/tickets');
    assert.match(r.text, /href="\/tickets\/3"/);
    assert.doesNotMatch(r.text, /href="\/tickets\/1"/);
  });

  it('user2 user1 tiketiga izoh yoza olmaydi (403)', async () => {
    const a = await h.login(env.app, U.user2);
    const r = await h.post(a, '/tickets/1/comments', { body: 'IDOR urinish' });
    assert.equal(r.status, 403);
  });
});

describe('T2 — Vertikal huquq oshirish: oddiy foydalanuvchi admin endpointiga', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  for (const path of ['/admin/users', '/admin/users/1', '/admin/sessions', '/admin/audit', '/admin/users/6/impersonate']) {
    it(`GET ${path} -> 403`, async () => {
      const a = await h.login(env.app, U.user1);
      assert.equal((await a.get(path)).status, 403);
    });
  }

  it("POST /admin/users/:id/roles (o'ziga admin berish) -> 403 va audit", async () => {
    const a = await h.login(env.app, U.user1);
    const r = await h.post(a, `/admin/users/${env.ids[U.user1]}/roles`, { role: 'admin', action: 'grant' });
    assert.equal(r.status, 403);
    const log = h.lastAudit(env.db, 'authz.denied');
    assert.equal(log.result, 'denied');
    assert.match(log.details, /admin:roles:manage/);
    const roles = env.db.all('SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ?', env.ids[U.user1]).map((x) => x.name);
    assert.deepEqual(roles, ['user']);
  });

  it('texnik tiketni biriktira olmaydi (faqat katta texnik) -> 403', async () => {
    const a = await h.login(env.app, U.tech1);
    const r = await h.post(a, '/tickets/1/assign', { assigneeId: env.ids[U.tech1] });
    assert.equal(r.status, 403);
  });

  it('admin ham o\'z rolini o\'zgartira olmaydi (C5)', async () => {
    const a = await h.login(env.app, U.admin);
    const r = await h.post(a, `/admin/users/${env.ids[U.admin]}/roles`, { role: 'admin', action: 'revoke' });
    assert.equal(r.status, 403);
  });
});

describe('T3 — Gorizontal huquq oshirish: bir xil roldagi boshqa foydalanuvchi resursi', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it('user2 user1 ning tiketini tahrirlay olmaydi (403)', async () => {
    const a = await h.login(env.app, U.user2);
    const r = await h.post(a, '/tickets/1/edit', { title: 'Buzildi!', description: 'gorizontal hujum urinishi', category: 'other', priority: 'low' });
    assert.equal(r.status, 403);
    assert.equal(env.db.get('SELECT title FROM tickets WHERE id = 1').title, 'Printer chop etmayapti');
  });

  it('user2 user1 ning tiketini bekor qila olmaydi (403)', async () => {
    const a = await h.login(env.app, U.user2);
    assert.equal((await h.post(a, '/tickets/1/cancel')).status, 403);
  });

  it("tech2 tech1 ga biriktirilgan tiketni ko'ra olmaydi (403)", async () => {
    const a = await h.login(env.app, U.tech2);
    assert.equal((await a.get('/tickets/1')).status, 403);
  });

  it("foydalanuvchi boshqa foydalanuvchi sessiyasini bekor qila olmaydi (403)", async () => {
    const victim = await h.login(env.app, U.user1);
    await victim.get('/dashboard');
    const ref = env.db.get('SELECT ref FROM sessions WHERE user_id = ?', env.ids[U.user1]).ref;
    const a = await h.login(env.app, U.user2);
    const r = await h.post(a, `/account/sessions/${ref}/revoke`);
    assert.equal(r.status, 403);
    assert.ok(env.db.get('SELECT 1 FROM sessions WHERE ref = ?', ref));
  });
});

describe('T4 — Mass assignment', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it("profilga role=admin, is_blocked, email qo'shilsa e'tiborsiz qoldiriladi", async () => {
    const a = await h.login(env.app, U.user1);
    const r = await h.post(a, '/account/profile', { displayName: 'Yangi Ism', role: 'admin', roles: 'admin', email: 'hacker@evil.com', is_blocked: '0', email_verified: '1' }, '/account');
    assert.equal(r.status, 200);
    const u = env.db.get('SELECT * FROM users WHERE id = ?', env.ids[U.user1]);
    assert.equal(u.display_name, 'Yangi Ism');
    assert.equal(u.email, U.user1);
    const roles = env.db.all('SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ?', u.id).map((x) => x.name);
    assert.deepEqual(roles, ['user']);
    assert.equal((await a.get('/admin/users')).status, 403);
    assert.match(h.lastAudit(env.db, 'account.profile_updated').details, /ignoredFields/);
  });

  it("tiket yaratishda status/assignee_id/created_by yuborilsa e'tiborsiz", async () => {
    const a = await h.login(env.app, U.user1);
    const r = await h.post(a, '/tickets', {
      title: 'Klaviatura ishlamayapti', description: 'Ba\'zi tugmalar bosilmayapti', category: 'hardware', priority: 'low',
      status: 'closed', assignee_id: env.ids[U.tech1], created_by: env.ids[U.user2],
    });
    assert.equal(r.status, 303);
    const id = Number(r.headers.location.split('/').pop());
    const t = env.db.get('SELECT * FROM tickets WHERE id = ?', id);
    assert.equal(t.status, 'open');
    assert.equal(t.assignee_id, null);
    assert.equal(t.created_by, env.ids[U.user1]);
  });
});

describe('T5 — Brute-force (A8)', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it("10 ta noto'g'ri parol: 5 tadan keyin bloklanadi, to'g'ri parol ham qabul qilinmaydi", async () => {
    const a = h.request.agent(env.app);
    const statuses = [];
    for (let i = 0; i < 10; i++) {
      const token = await h.csrf(a);
      const r = await a.post('/login').type('form').send({ _csrf: token, email: U.user2, password: `notogri-parol-${i}` });
      statuses.push(r.status);
    }
    assert.deepEqual(statuses.slice(0, 5), [401, 401, 401, 401, 401]);
    assert.ok(statuses.slice(5).every((s) => s === 429), statuses.join(','));
    const token = await h.csrf(a);
    const r = await a.post('/login').type('form').send({ _csrf: token, email: U.user2, password: h.PASSWORD });
    assert.equal(r.status, 429);
    assert.ok(h.lastAudit(env.db, 'auth.lockout'));
  });

  it("mavjud bo'lmagan email ham xuddi shunday bloklanadi (email mavjudligi oshkor bo'lmaydi)", async () => {
    const a = h.request.agent(env.app);
    let last;
    for (let i = 0; i < 6; i++) {
      const token = await h.csrf(a);
      last = await a.post('/login').type('form').send({ _csrf: token, email: 'yoq@helpdesk.local', password: 'xxxxxxxxxxx' });
    }
    assert.equal(last.status, 429);
  });
});

describe('T6 — Session fixation (B2)', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it("kirishdan oldingi va keyingi sessiya ID farq qiladi, eski ID ishlamaydi", async () => {
    const a = h.request.agent(env.app);
    const page = await a.get('/login');
    const before = h.sidFrom(page);
    assert.ok(before);
    const r = await a.post('/login').type('form').send({ _csrf: h.csrfFrom(page.text), email: U.user1, password: h.PASSWORD });
    const after = h.sidFrom(r);
    assert.ok(after);
    assert.notEqual(before, after);
    // Hujumchi "qotirib qo'ygan" eski ID bilan kira olmaydi
    const attacker = await h.request(env.app).get('/dashboard').set('Cookie', `hd_sid=${before}`);
    assert.equal(attacker.status, 401);
  });

  it('cookie atributlari: HttpOnly, SameSite=Lax (Secure — prod sozlamasida)', async () => {
    const r = await h.request(env.app).get('/login');
    const c = [].concat(r.headers['set-cookie'])[0];
    assert.match(c, /HttpOnly/);
    assert.match(c, /SameSite=Lax/);
    const { serializeCookie } = require('../src/security/session');
    assert.match(serializeCookie('hd_sid', 'x', { secure: true, sameSite: 'Lax' }), /; Secure/);
  });
});

describe("T7 — Logout'dan keyin eski cookie (B4)", () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it('logoutdan keyin eski cookie bilan so\'rov -> 401 (login sahifasi)', async () => {
    const a = h.request.agent(env.app);
    const page = await a.get('/login');
    const r = await a.post('/login').type('form').send({ _csrf: h.csrfFrom(page.text), email: U.user1, password: h.PASSWORD });
    const sid = h.sidFrom(r);
    assert.equal((await a.get('/tickets')).status, 200);
    const out = await h.post(a, '/logout');
    assert.equal(out.status, 303);
    const replay = await h.request(env.app).get('/tickets').set('Cookie', `hd_sid=${sid}`);
    assert.equal(replay.status, 401);
    assert.match(replay.text, /Tizimga kirish/);
  });

  it('"barcha qurilmalardan chiqish" barcha sessiyalarni bekor qiladi', async () => {
    const d1 = await h.login(env.app, U.tech1);
    const d2 = await h.login(env.app, U.tech1);
    assert.equal((await d2.get('/dashboard')).status, 200);
    await h.post(d1, '/account/sessions/revoke-all', {}, '/account/sessions');
    assert.equal((await d2.get('/dashboard')).status, 401);
    assert.equal(env.db.get('SELECT COUNT(*) n FROM sessions WHERE user_id = ?', env.ids[U.tech1]).n, 0);
  });

  it('harakatsizlik muddati (idle) o\'tgan sessiya rad etiladi (B3)', async () => {
    const a = await h.login(env.app, U.user2);
    env.db.run('UPDATE sessions SET last_seen = ? WHERE user_id = ?', Date.now() - env.cfg.session.idleMs - 1000, env.ids[U.user2]);
    const r = await a.get('/dashboard');
    assert.equal(r.status, 401);
    assert.match(r.text, /Sessiya muddati tugadi/);
  });

  it('absolyut muddat o\'tgan sessiya rad etiladi (B3)', async () => {
    const a = await h.login(env.app, U.user2);
    env.db.run('UPDATE sessions SET absolute_expires = ? WHERE user_id = ?', Date.now() - 1, env.ids[U.user2]);
    assert.equal((await a.get('/dashboard')).status, 401);
  });
});

describe('T8 — OAuth state (A6)', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  async function start(agent) {
    const r = await agent.get('/auth/google');
    assert.equal(r.status, 303);
    return new URL(r.headers.location);
  }

  it("avtorizatsiya so'rovida state, nonce, PKCE S256 va to'g'ri scope bor", async () => {
    const u = await start(h.request.agent(env.app));
    assert.equal(u.origin + u.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
    assert.equal(u.searchParams.get('response_type'), 'code');
    assert.equal(u.searchParams.get('scope'), 'openid email profile');
    assert.equal(u.searchParams.get('code_challenge_method'), 'S256');
    assert.match(u.searchParams.get('code_challenge'), /^[A-Za-z0-9_-]{43}$/);
    assert.match(u.searchParams.get('state'), /^[A-Za-z0-9_-]{43}$/);
    assert.match(u.searchParams.get('nonce'), /^[A-Za-z0-9_-]{43}$/);
  });

  it("state'siz callback -> rad etiladi (400), token almashtirilmaydi", async () => {
    const a = h.request.agent(env.app);
    await start(a);
    env.google.lastExchange = null;
    const r = await a.get('/auth/google/callback?code=abc');
    assert.equal(r.status, 400);
    assert.equal(env.google.lastExchange, null);
    assert.match(h.lastAudit(env.db, 'auth.google').details, /state_mismatch/);
  });

  it('boshqa state bilan callback -> rad etiladi (400)', async () => {
    const a = h.request.agent(env.app);
    await start(a);
    const r = await a.get('/auth/google/callback?code=abc&state=boshqa-state-qiymati');
    assert.equal(r.status, 400);
  });

  it("hujumchining (boshqa sessiyadagi) state'i qurbon sessiyasida ishlamaydi", async () => {
    const attacker = h.request.agent(env.app);
    const au = await start(attacker);
    const victim = h.request.agent(env.app);
    await start(victim);
    const r = await victim.get(`/auth/google/callback?code=attacker-code&state=${au.searchParams.get('state')}`);
    assert.equal(r.status, 400);
  });

  it("to'g'ri state + yaroqli id_token -> kirish muvaffaqiyatli, code_verifier yuborilgan, state bir martalik", async () => {
    const a = h.request.agent(env.app);
    const u = await start(a);
    env.google.nextIdToken = h.signIdToken(h.googleClaims({ nonce: u.searchParams.get('nonce'), sub: 'g-111', email: 'yangi.google@gmail.com' }));
    const r = await a.get(`/auth/google/callback?code=good-code&state=${u.searchParams.get('state')}`);
    assert.equal(r.status, 303);
    assert.equal(r.headers.location, '/dashboard');
    assert.equal(require('../src/security/crypto-utils').sha256b64url(env.google.lastExchange.codeVerifier), u.searchParams.get('code_challenge'));
    assert.equal((await a.get('/dashboard')).status, 200);
    // Xuddi shu state qayta ishlatilsa — rad etiladi
    const replay = await a.get(`/auth/google/callback?code=good-code&state=${u.searchParams.get('state')}`);
    assert.equal(replay.status, 400);
  });
});

describe('T9 — Soxta id_token (A5)', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  async function attempt(makeToken) {
    const a = h.request.agent(env.app);
    const u = new URL((await a.get('/auth/google')).headers.location);
    env.google.nextIdToken = makeToken(u.searchParams.get('nonce'));
    const r = await a.get(`/auth/google/callback?code=c&state=${u.searchParams.get('state')}`);
    return { r, dash: await a.get('/dashboard') };
  }

  const crypto = require('node:crypto');
  const otherKey = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  const cases = {
    'imzosi buzilgan (payload o\'zgartirilgan)': (nonce) => {
      const [hh, , s] = h.signIdToken(h.googleClaims({ nonce })).split('.');
      const p = Buffer.from(JSON.stringify(h.googleClaims({ nonce, email: 'admin@helpdesk.local' }))).toString('base64url');
      return `${hh}.${p}.${s}`;
    },
    'boshqa kalit bilan imzolangan': (nonce) => h.signIdToken(h.googleClaims({ nonce }), { key: otherKey }),
    "aud boshqa ilovaniki": (nonce) => h.signIdToken(h.googleClaims({ nonce, aud: 'other-app.apps.googleusercontent.com', azp: 'other-app.apps.googleusercontent.com' })),
    'iss Google emas': (nonce) => h.signIdToken(h.googleClaims({ nonce, iss: 'https://evil.example.com' })),
    'muddati o\'tgan (exp)': (nonce) => h.signIdToken(h.googleClaims({ nonce, exp: Math.floor(Date.now() / 1000) - 3600 })),
    'nonce mos emas (replay)': () => h.signIdToken(h.googleClaims({ nonce: 'eski-nonce' })),
    'email_verified=false': (nonce) => h.signIdToken(h.googleClaims({ nonce, email_verified: false })),
    'alg=none (imzosiz)': (nonce) => {
      const hh = Buffer.from(JSON.stringify({ alg: 'none', kid: h.KID })).toString('base64url');
      return `${hh}.${Buffer.from(JSON.stringify(h.googleClaims({ nonce }))).toString('base64url')}.`;
    },
  };

  for (const [name, make] of Object.entries(cases)) {
    it(`${name} -> kirish rad etiladi`, async () => {
      const { r, dash } = await attempt(make);
      assert.equal(r.status, 401);
      assert.equal(dash.status, 401);
    });
  }
});

describe('T10 — Open redirect', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  const evil = ['https://evil.com', '//evil.com', '/\\evil.com', 'http:evil.com', 'javascript:alert(1)', '/%2F%2Fevil.com', ' https://evil.com', '/login'];
  for (const next of evil) {
    it(`next=${JSON.stringify(next)} -> faqat ichki sahifaga yo'naltiriladi`, async () => {
      const a = h.request.agent(env.app);
      const token = await h.csrf(a);
      const r = await a.post('/login').type('form').send({ _csrf: token, email: U.user1, password: h.PASSWORD, next });
      assert.equal(r.status, 303);
      assert.equal(r.headers.location, '/dashboard');
    });
  }

  it("oq ro'yxatdagi ichki manzil (/tickets/1) qabul qilinadi", async () => {
    const a = h.request.agent(env.app);
    const token = await h.csrf(a);
    const r = await a.post('/login').type('form').send({ _csrf: token, email: U.user1, password: h.PASSWORD, next: '/tickets/1' });
    assert.equal(r.headers.location, '/tickets/1');
  });

  it("Google redirect_uri faqat .env dagi qiymat — so'rovdan olinmaydi", async () => {
    const a = h.request.agent(env.app);
    const r = await a.get('/auth/google?redirect_uri=https://evil.com/cb');
    assert.equal(new URL(r.headers.location).searchParams.get('redirect_uri'), env.cfg.google.redirectUri);
  });
});

describe('T11 — CSRF', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it("CSRF tokensiz rol o'zgartirish so'rovi rad etiladi (403)", async () => {
    const a = await h.login(env.app, U.admin);
    const r = await a.post(`/admin/users/${env.ids[U.user1]}/roles`).type('form').send({ role: 'admin', action: 'grant' });
    assert.equal(r.status, 403);
    assert.ok(h.lastAudit(env.db, 'csrf.rejected'));
  });

  it("boshqa saytdan (Origin: evil) to'g'ri token bilan ham rad etiladi", async () => {
    const a = await h.login(env.app, U.admin);
    const token = await h.csrf(a, '/admin/users');
    const r = await a.post(`/admin/users/${env.ids[U.user1]}/roles`).set('Origin', 'https://evil.example').type('form').send({ _csrf: token, role: 'admin', action: 'grant' });
    assert.equal(r.status, 403);
  });

  it("noto'g'ri token bilan rad etiladi; to'g'ri token va origin bilan ishlaydi", async () => {
    const a = await h.login(env.app, U.admin);
    const bad = await a.post(`/admin/users/${env.ids[U.user1]}/roles`).type('form').send({ _csrf: 'x'.repeat(43), role: 'technician', action: 'grant' });
    assert.equal(bad.status, 403);
    const token = await h.csrf(a, '/admin/users');
    const good = await a.post(`/admin/users/${env.ids[U.user1]}/roles`).set('Origin', 'http://localhost:3000').type('form').send({ _csrf: token, role: 'technician', action: 'grant' });
    assert.equal(good.status, 303);
    assert.ok(h.lastAudit(env.db, 'admin.role_granted'));
  });

  it('login formasi ham CSRF bilan himoyalangan (login CSRF)', async () => {
    const r = await h.request(env.app).post('/login').type('form').send({ email: U.user1, password: h.PASSWORD });
    assert.equal(r.status, 403);
  });
});

describe('T12 — Variant qoidasini chetlab o\'tish (ABAC + impersonation)', () => {
  let env;
  before(async () => { env = await h.makeApp(); });

  it('tech2 tech1 ga biriktirilgan #1 tiketni yopa olmaydi (ABAC) — 403 va audit', async () => {
    const a = await h.login(env.app, U.tech2);
    const r = await h.post(a, '/tickets/1/close', { resolution: 'yopdim' });
    assert.equal(r.status, 403);
    assert.match(h.lastAudit(env.db, 'authz.denied').details, /abac_not_assignee/);
    assert.equal(env.db.get('SELECT status FROM tickets WHERE id = 1').status, 'open');
  });

  it("katta texnik ham o'ziga biriktirilmagan tiketni yopa olmaydi", async () => {
    const a = await h.login(env.app, U.senior);
    assert.equal((await h.post(a, '/tickets/1/close', { resolution: 'x-yechim' })).status, 403);
  });

  it("yopish so'roviga assignee_id qo'shib qoidani aylanib o'tib bo'lmaydi", async () => {
    const a = await h.login(env.app, U.tech2);
    const r = await h.post(a, '/tickets/1/close', { resolution: 'yechim', assignee_id: env.ids[U.tech2], assigneeId: env.ids[U.tech2] });
    assert.equal(r.status, 403);
  });

  it('biriktirilmagan (#3) tiketni hech bir texnik yopa olmaydi', async () => {
    const a = await h.login(env.app, U.tech1);
    assert.equal((await h.post(a, '/tickets/3/close', { resolution: 'yechim' })).status, 403);
  });

  it('tech1 o\'ziga biriktirilgan #1 tiketni yopadi (ijobiy holat)', async () => {
    const a = await h.login(env.app, U.tech1);
    const r = await h.post(a, '/tickets/1/close', { resolution: 'Qog\'oz olib tashlandi' });
    assert.equal(r.status, 303);
    const t = env.db.get('SELECT * FROM tickets WHERE id = 1');
    assert.equal(t.status, 'closed');
    assert.equal(t.closed_by, env.ids[U.tech1]);
  });

  it('qayta biriktirilgandan keyin eski texnik tiketni yopa olmaydi', async () => {
    const senior = await h.login(env.app, U.senior);
    assert.equal((await h.post(senior, '/tickets/4/assign', { assigneeId: env.ids[U.tech2] })).status, 303);
    const t1 = await h.login(env.app, U.tech1);
    assert.equal((await h.post(t1, '/tickets/4/close', { resolution: 'yechim' })).status, 403);
  });

  it("oddiy foydalanuvchiga tiket biriktirib bo'lmaydi", async () => {
    const senior = await h.login(env.app, U.senior);
    const r = await h.post(senior, '/tickets/3/assign', { assigneeId: env.ids[U.user1] });
    assert.equal(r.status, 403);
  });

  describe('Impersonation (o\'ziga xos vazifa)', () => {
    async function impersonate(admin, targetId, extra = {}) {
      return h.post(admin, `/admin/users/${targetId}/impersonate`, { reason: 'Tiket #2 muammosini tekshirish', password: h.PASSWORD, ...extra }, `/admin/users/${targetId}/impersonate`);
    }

    it('banner ko\'rsatiladi, admin huquqlari ishlamaydi, auditda ikkala ID', async () => {
      const admin = await h.login(env.app, U.admin);
      const r = await impersonate(admin, env.ids[U.user1]);
      assert.equal(r.status, 303);
      const start = h.lastAudit(env.db, 'impersonation.start');
      assert.equal(start.user_id, env.ids[U.user1]);
      assert.equal(start.impersonator_id, env.ids[U.admin]);

      const dash = await admin.get('/dashboard');
      assert.match(dash.text, /impersonation rejimi/);
      assert.match(dash.text, new RegExp(U.admin));
      // Impersonation paytida admin panel yopiq (faqat foydalanuvchi ruxsatlari)
      assert.equal((await admin.get('/admin/users')).status, 403);
      // Amal: izoh — auditda user_id = user1, impersonator_id = admin
      assert.equal((await h.post(admin, '/tickets/2/comments', { body: 'Admin tekshiruvi' })).status, 303);
      const c = h.lastAudit(env.db, 'ticket.commented');
      assert.equal(c.user_id, env.ids[U.user1]);
      assert.equal(c.impersonator_id, env.ids[U.admin]);
      const comment = env.db.get('SELECT * FROM ticket_comments ORDER BY id DESC LIMIT 1');
      assert.equal(comment.impersonator_id, env.ids[U.admin]);
      // Xavfsizlik sozlamalari taqiqlangan
      assert.equal((await h.post(admin, '/account/password', { currentPassword: h.PASSWORD, password: 'Yangi-Parol-2026!', password2: 'Yangi-Parol-2026!' }, '/account')).status, 403);
      assert.equal((await admin.get('/account/2fa/setup')).status, 403);
      // Tugatish
      assert.equal((await h.post(admin, '/impersonation/stop')).status, 303);
      assert.equal((await admin.get('/admin/users')).status, 200);
      const end = h.lastAudit(env.db, 'impersonation.end');
      assert.equal(end.user_id, env.ids[U.user1]);
      assert.equal(end.impersonator_id, env.ids[U.admin]);
    });

    it('qayta tasdiqlashsiz (parolsiz) impersonation boshlanmaydi', async () => {
      const admin = await h.login(env.app, U.admin);
      const r = await impersonate(admin, env.ids[U.user1], { password: 'notogri-parol' });
      assert.equal(r.status, 401);
      assert.doesNotMatch((await admin.get('/dashboard')).text, /impersonation rejimi/);
    });

    it("boshqa admin nomidan kirish taqiqlangan", async () => {
      const admin = await h.login(env.app, U.admin);
      env.db.run("INSERT INTO user_roles(user_id, role_id, granted_at) SELECT ?, id, ? FROM roles WHERE name = 'admin'", env.ids[U.senior], Date.now());
      const r = await h.post(admin, `/admin/users/${env.ids[U.senior]}/impersonate`, { reason: 'urinish-sababi', password: h.PASSWORD }, '/admin/users');
      assert.equal(r.status, 403);
      env.db.run("DELETE FROM user_roles WHERE user_id = ? AND role_id = (SELECT id FROM roles WHERE name = 'admin')", env.ids[U.senior]);
    });

    it("oddiy foydalanuvchi impersonation boshlay olmaydi", async () => {
      const u = await h.login(env.app, U.user1);
      const r = await h.post(u, `/admin/users/${env.ids[U.user2]}/impersonate`, { reason: 'urinish-sababi', password: h.PASSWORD });
      assert.equal(r.status, 403);
    });

    it('impersonation 30 daqiqadan keyin avtomatik tugaydi', async () => {
      const admin = await h.login(env.app, U.admin);
      await impersonate(admin, env.ids[U.user2]);
      const row = env.db.get("SELECT id_hash, data FROM sessions WHERE data LIKE '%impersonation%' ORDER BY created_at DESC LIMIT 1");
      const data = JSON.parse(row.data);
      data.impersonation.startedAt = Date.now() - env.cfg.impersonation.maxMs - 1000;
      env.db.run('UPDATE sessions SET data = ? WHERE id_hash = ?', JSON.stringify(data), row.id_hash);
      const dash = await admin.get('/dashboard');
      assert.doesNotMatch(dash.text, /impersonation rejimi/);
      assert.match(h.lastAudit(env.db, 'impersonation.end').details, /timeout/);
    });
  });
});
