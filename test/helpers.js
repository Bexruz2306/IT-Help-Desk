'use strict';
// Test yordamchilari: xotiradagi (in-memory) baza, demo foydalanuvchilar, soxta Google (JWKS + token endpoint).
process.env.NODE_ENV = 'test';
const crypto = require('node:crypto');
const request = require('supertest');
const { buildConfig } = require('../src/config');
const { openDatabase } = require('../src/db');
const { createApp } = require('../src/app');
const { seedDemo } = require('../src/db/seed');

const PASSWORD = 'Demo-Parol-2026!';
const CLIENT_ID = 'test-client.apps.googleusercontent.com';

// ---- Soxta Google: o'z RSA kalitimiz bilan imzolangan id_token ----
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KID = 'test-kid-1';
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: KID, alg: 'RS256', use: 'sig' };
const fakeJwks = { getKey: async (kid) => (kid === KID ? jwk : null) };

function signIdToken(claims, { key = privateKey, header = {} } = {}) {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: KID, typ: 'JWT', ...header })).toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = crypto.sign('RSA-SHA256', Buffer.from(`${h}.${p}`), key).toString('base64url');
  return `${h}.${p}.${sig}`;
}

function googleClaims(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: 'https://accounts.google.com',
    aud: CLIENT_ID,
    azp: CLIENT_ID,
    sub: '1234567890',
    email: 'newuser@gmail.com',
    email_verified: true,
    name: 'Google Foydalanuvchi',
    iat: now,
    exp: now + 3600,
    nonce: 'set-me',
    ...overrides,
  };
}

async function makeApp() {
  const cfg = buildConfig({
    env: 'test',
    appSecret: crypto.randomBytes(32).toString('hex'),
    cookie: { name: 'hd_sid', secure: false, sameSite: 'Lax' },
    google: { clientId: CLIENT_ID, clientSecret: 'test-secret', redirectUri: 'http://localhost:3000/auth/google/callback', flowTtlMs: 600000 },
  });
  cfg.googleEnabled = true;
  const db = openDatabase(':memory:');
  const ids = await seedDemo(db, PASSWORD, 4); // testda tezlik uchun cost=4; ilova o'zi 12 ishlatadi
  const google = { nextIdToken: null, lastExchange: null };
  const deps = {
    jwks: fakeJwks,
    exchangeCode: async (args) => {
      google.lastExchange = args;
      return { access_token: 'ya29.test', id_token: google.nextIdToken };
    },
  };
  const app = createApp({ config: cfg, db, deps });
  return { app, db, cfg, ids, google, ctx: app.locals.ctx };
}

const csrfFrom = (html) => {
  const m = /name="_csrf" value="([^"]+)"/.exec(html);
  if (!m) throw new Error('CSRF token topilmadi');
  return m[1];
};

async function csrf(agent, path = '/login') {
  const r = await agent.get(path);
  return csrfFrom(r.text);
}

const sidFrom = (res) => {
  const c = [].concat(res.headers['set-cookie'] || []).find((x) => x.startsWith('hd_sid='));
  return c ? c.split(';')[0].slice('hd_sid='.length) : null;
};

async function login(app, email, password = PASSWORD) {
  const agent = request.agent(app);
  const token = await csrf(agent, '/login');
  const res = await agent.post('/login').type('form').send({ _csrf: token, email, password });
  if (res.status !== 303) throw new Error(`Login muvaffaqiyatsiz: ${email} -> ${res.status}`);
  return agent;
}

/** Himoyalangan sahifadan CSRF token olib, POST yuboradi. */
async function post(agent, path, data = {}, from = '/dashboard') {
  const token = await csrf(agent, from);
  return agent.post(path).type('form').send({ _csrf: token, ...data });
}

const lastAudit = (db, event) => db.get('SELECT * FROM audit_log WHERE event = ? ORDER BY id DESC LIMIT 1', event);

module.exports = { request, makeApp, login, post, csrf, csrfFrom, sidFrom, PASSWORD, CLIENT_ID, signIdToken, googleClaims, fakeJwks, jwk, KID, lastAudit };
