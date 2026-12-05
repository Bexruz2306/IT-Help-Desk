'use strict';
// A4–A6: Google OAuth 2.0 / OpenID Connect — Authorization Code + PKCE (o'z kodimizda).
//
//  2-qadam  createAuthRequest(): state, nonce, code_verifier yaratiladi; brauzer Google'ga yo'naltiriladi
//  5-qadam  callback'da state sessiyadagi qiymat bilan solishtiriladi (routes/google.js)
//  6-qadam  exchangeCode(): code + code_verifier token endpointiga yuboriladi
//  8-qadam  verifyIdToken(): imzo (JWKS, RS256), iss, aud, azp, exp, iat, nonce, email_verified
const crypto = require('node:crypto');
const { randomToken, sha256b64url, safeEqual } = require('./crypto-utils');

const AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
const JWKS_URI = 'https://www.googleapis.com/oauth2/v3/certs';
const ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);
const CLOCK_SKEW_S = 60;

class IdTokenError extends Error {
  constructor(reason) {
    super(`id_token rad etildi: ${reason}`);
    this.reason = reason;
  }
}

/** PKCE (RFC 7636): code_verifier = 43 belgili tasodifiy qator, code_challenge = BASE64URL(SHA256(verifier)). */
function createPkcePair() {
  const verifier = randomToken(32);
  return { verifier, challenge: sha256b64url(verifier), method: 'S256' };
}

function createAuthRequest({ clientId, redirectUri }) {
  const state = randomToken(32); // CSRF'ga qarshi (A6)
  const nonce = randomToken(32); // id_token qayta ishlatilishiga (replay) qarshi
  const pkce = createPkcePair();
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email profile',
    state,
    nonce,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    prompt: 'select_account',
  });
  return { url: `${AUTH_ENDPOINT}?${params}`, state, nonce, codeVerifier: pkce.verifier };
}

/** Authorization code'ni tokenlarga almashtirish (server -> Google, client_secret faqat serverda). */
async function exchangeCode({ code, codeVerifier, clientId, clientSecret, redirectUri, fetchImpl = fetch }) {
  const res = await fetchImpl(TOKEN_ENDPOINT, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      code_verifier: codeVerifier,
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uri: redirectUri,
    }),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok || !json.id_token) {
    const err = new Error(`Token almashtirish muvaffaqiyatsiz: ${json.error || res.status}`);
    err.oauthError = json.error || `http_${res.status}`;
    throw err;
  }
  return json; // { access_token, id_token, expires_in, scope, token_type }
}

/** Google ochiq kalitlari (JWKS) keshi. Noma'lum kid kelsa (kalit rotatsiyasi) qayta yuklanadi. */
function createJwksClient({ uri = JWKS_URI, fetchImpl = fetch, minRefreshMs = 60_000 } = {}) {
  let keys = new Map();
  let expiresAt = 0;
  let lastFetch = 0;

  async function refresh() {
    lastFetch = Date.now();
    const res = await fetchImpl(uri);
    if (!res.ok) throw new Error(`JWKS yuklanmadi: ${res.status}`);
    const json = await res.json();
    keys = new Map(json.keys.map((k) => [k.kid, k]));
    const maxAge = /max-age=(\d+)/.exec(res.headers?.get?.('cache-control') || '');
    expiresAt = Date.now() + (maxAge ? Number(maxAge[1]) * 1000 : 3600_000);
  }

  return {
    async getKey(kid) {
      if (Date.now() > expiresAt) await refresh();
      if (!keys.has(kid) && Date.now() - lastFetch > minRefreshMs) await refresh();
      return keys.get(kid) || null;
    },
  };
}

function decodeSegment(seg) {
  if (!/^[A-Za-z0-9_-]*$/.test(seg)) throw new IdTokenError('malformed');
  try {
    return JSON.parse(Buffer.from(seg, 'base64url').toString('utf8'));
  } catch {
    throw new IdTokenError('malformed');
  }
}

/**
 * id_token'ni to'liq tekshirish. Har qanday shart bajarilmasa IdTokenError tashlanadi.
 * Faqat tekshirilgan claim'lar qaytariladi.
 */
async function verifyIdToken(idToken, { clientId, nonce, jwks, now = Date.now() }) {
  if (typeof idToken !== 'string') throw new IdTokenError('missing');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new IdTokenError('malformed');
  const [h, p, s] = parts;
  const header = decodeSegment(h);

  // Algoritm qat'iy belgilangan: "none", HS256 va boshqalar rad etiladi (alg confusion'ga qarshi)
  if (header.alg !== 'RS256') throw new IdTokenError('alg_not_allowed');
  if (typeof header.kid !== 'string') throw new IdTokenError('kid_missing');

  // 1) Imzo — Google JWKS dagi ochiq kalit bilan
  const jwk = await jwks.getKey(header.kid);
  if (!jwk || jwk.kty !== 'RSA') throw new IdTokenError('unknown_kid');
  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const validSig = crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url'));
  if (!validSig) throw new IdTokenError('bad_signature');

  const c = decodeSegment(p);
  const nowS = Math.floor(now / 1000);

  // 2) iss — token Google tomonidan berilgan
  if (!ISSUERS.has(c.iss)) throw new IdTokenError('bad_iss');
  // 3) aud — token aynan bizning ilova uchun berilgan
  const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
  if (!aud.includes(clientId)) throw new IdTokenError('bad_aud');
  if ((aud.length > 1 || c.azp !== undefined) && c.azp !== clientId) throw new IdTokenError('bad_azp');
  // 4) exp / iat — muddati o'tmagan
  if (typeof c.exp !== 'number' || c.exp + CLOCK_SKEW_S < nowS) throw new IdTokenError('expired');
  if (typeof c.iat !== 'number' || c.iat - CLOCK_SKEW_S > nowS) throw new IdTokenError('iat_in_future');
  // 5) nonce — aynan shu login so'rovi uchun berilgan (replay'ga qarshi)
  if (!nonce || !safeEqual(String(c.nonce || ''), nonce)) throw new IdTokenError('bad_nonce');
  // 6) email_verified — tasdiqlanmagan email bilan kirish/bog'lash taqiqlanadi (A7)
  if (c.email_verified !== true && c.email_verified !== 'true') throw new IdTokenError('email_not_verified');
  if (typeof c.sub !== 'string' || !c.sub) throw new IdTokenError('sub_missing');
  if (typeof c.email !== 'string' || !c.email.includes('@')) throw new IdTokenError('email_missing');

  return { sub: c.sub, email: c.email.toLowerCase(), emailVerified: true, name: c.name || c.email, hd: c.hd || null };
}

module.exports = {
  AUTH_ENDPOINT,
  TOKEN_ENDPOINT,
  JWKS_URI,
  IdTokenError,
  createPkcePair,
  createAuthRequest,
  exchangeCode,
  createJwksClient,
  verifyIdToken,
};
