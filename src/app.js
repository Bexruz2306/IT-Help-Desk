'use strict';
const path = require('node:path');
const express = require('express');
const { buildConfig } = require('./config');
const { openDatabase } = require('./db');
const { createAudit } = require('./audit/audit');
const { createSessionStore } = require('./security/session');
const { csrfProtection } = require('./security/csrf');
const { createThrottle } = require('./security/throttle');
const { createMailer } = require('./mail/mailer');
const { createRbac } = require('./authz/rbac');
const { createAuthService } = require('./services/auth-service');

/**
 * Ilovani yaratadi. deps orqali testlarda Google token endpointi va JWKS almashtiriladi.
 */
function createApp({ config, db, deps = {} } = {}) {
  const cfg = config || buildConfig();
  db = db || openDatabase(cfg.dbFile);
  const audit = createAudit(db);
  const { store: sessionStore, middleware: sessionMiddleware } = createSessionStore(db, cfg);
  const throttle = createThrottle(db, cfg);
  const mailer = deps.mailer || createMailer(cfg);
  const rbac = createRbac({ db, audit, cfg, sessionStore });
  const auth = createAuthService({ db, cfg, audit });
  const ctx = { db, cfg, audit, sessionStore, throttle, mailer, rbac, auth, deps };

  const app = express();
  app.disable('x-powered-by');
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));
  app.set('trust proxy', false);

  // Xavfsizlik sarlavhalari
  app.use((req, res, next) => {
    res.set({
      'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; form-action 'self' https://accounts.google.com; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'same-origin',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cache-Control': 'no-store',
    });
    next();
  });
  app.use('/static', express.static(path.join(__dirname, 'public'), { maxAge: '1h', index: false }));
  app.use(express.urlencoded({ extended: false, limit: '50kb' }));

  app.use(sessionMiddleware(audit)); // B1–B3
  app.use(rbac.loadUser); // kim? (autentifikatsiya natijasi) + impersonation
  app.use((req, res, next) => {
    res.locals.user = req.user;
    res.locals.impersonator = req.impersonator;
    res.locals.impersonation = req.impersonation || null;
    res.locals.googleEnabled = cfg.googleEnabled;
    res.locals.path = req.path;
    res.locals.can = (p) => Boolean(req.user && req.user.permissions.has(p));
    res.locals.fmt = (ts) => (ts ? new Date(ts).toLocaleString('uz-UZ', { hour12: false }) : '—');
    next();
  });
  app.use(csrfProtection(cfg, audit)); // T11
  app.use(rbac.enforceAuthentication); // deny by default (C2)

  app.use(require('./routes/auth')(ctx));
  app.use(require('./routes/google')(ctx));
  app.use(require('./routes/account')(ctx));
  app.use(require('./routes/tickets')(ctx));
  app.use(require('./routes/admin')(ctx));

  app.use((req, res) => res.status(404).render('error', { title: 'Topilmadi', message: 'Sahifa topilmadi.', status: 404 }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    console.error(err);
    audit.log(req, 'app.error', 'failure', { details: { path: req.path, message: err.message } });
    res.status(500).render('error', { title: 'Xatolik', message: 'Ichki xatolik yuz berdi.', status: 500 });
  });

  app.locals.ctx = ctx;
  return app;
}

module.exports = { createApp };
