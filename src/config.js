'use strict';
// Barcha sozlamalar .env dan o'qiladi. Maxfiy qiymatlar (client_secret, APP_SECRET)
// kodda saqlanmaydi (D2).
require('dotenv').config({ quiet: true });

const int = (v, d) => (v === undefined || v === '' ? d : parseInt(v, 10));

function buildConfig(overrides = {}) {
  const port = int(process.env.PORT, 3000);
  const baseUrl = (process.env.BASE_URL || `http://localhost:${port}`).replace(/\/$/, '');
  const cfg = {
    env: process.env.NODE_ENV || 'development',
    port,
    baseUrl,
    dbFile: process.env.DB_FILE || 'data/helpdesk.db',
    appSecret: process.env.APP_SECRET || '',
    cookie: {
      name: 'hd_sid',
      // Chrome/Firefox localhost'ni "xavfsiz kontekst" deb hisoblaydi, shuning uchun
      // http://localhost da ham Secure cookie ishlaydi.
      secure: process.env.COOKIE_SECURE !== 'false',
      sameSite: 'Lax', // Strict bo'lsa Google'dan qaytishda (cross-site GET) cookie yuborilmaydi
    },
    session: {
      idleMs: int(process.env.SESSION_IDLE_MINUTES, 30) * 60 * 1000,
      absoluteMs: int(process.env.SESSION_ABSOLUTE_HOURS, 8) * 60 * 60 * 1000,
    },
    password: {
      bcryptCost: 12, // A2: cost >= 12
      minLength: 10, // A3
      maxBytes: 72, // bcrypt 72 baytdan keyingi qismni e'tiborsiz qoldiradi
    },
    lockout: {
      maxFailures: 5, // A8: 5 ta xatodan keyin bloklash
      lockMs: 15 * 60 * 1000,
      ipMaxFailures: 30,
      windowMs: 15 * 60 * 1000,
    },
    tokens: {
      resetTtlMs: 15 * 60 * 1000, // A10: 15 daqiqa
      verifyTtlMs: 24 * 60 * 60 * 1000,
    },
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID || '',
      clientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
      redirectUri: process.env.GOOGLE_REDIRECT_URI || `${baseUrl}/auth/google/callback`,
      flowTtlMs: 10 * 60 * 1000,
    },
    impersonation: {
      maxMs: 30 * 60 * 1000,
    },
    mail: {
      host: process.env.SMTP_HOST || '',
      port: int(process.env.SMTP_PORT, 587),
      user: process.env.SMTP_USER || '',
      pass: process.env.SMTP_PASS || '',
      from: process.env.MAIL_FROM || 'IT Help Desk <no-reply@helpdesk.local>',
      outboxDir: process.env.MAIL_OUTBOX || 'data/outbox',
    },
    ...overrides,
  };
  if (!cfg.appSecret || cfg.appSecret.length < 32) {
    if (cfg.env === 'production') throw new Error('APP_SECRET .env da kamida 32 belgi bo\'lishi shart');
    // Dev/test: har ishga tushishda vaqtinchalik kalit (TOTP sirlari qayta ishga tushganda o'qilmay qoladi)
    cfg.appSecret = cfg.appSecret || require('crypto').randomBytes(32).toString('hex');
    cfg.appSecretEphemeral = true;
  }
  cfg.googleEnabled = Boolean(cfg.google.clientId && cfg.google.clientSecret);
  return cfg;
}

module.exports = { buildConfig };
