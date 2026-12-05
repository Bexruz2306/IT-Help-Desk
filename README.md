# IT Help Desk (tiketlar) — autentifikatsiya va avtorizatsiya

“Foydalanishlarni boshqarish” fanidan individual loyiha, **16-variant**.
Talaba: Baxranov Bexruz Saidqul o‘g‘li, guruh AMIT-KUN-AX-UZ-2402.

| | |
|---|---|
| Tizim | IT Help Desk (tiketlar) |
| Rollar | Foydalanuvchi, texnik, katta texnik, admin |
| ABAC qoidasi | Texnik faqat o‘ziga biriktirilgan tiketni yopadi |
| O‘ziga xos vazifa | Admin foydalanuvchi nomidan kirishi (impersonation): banner ko‘rsatiladi va auditda ikkala ID yoziladi |
| Texnologiyalar | Node.js 22.13+ (24 tavsiya), Express 5, EJS, SQLite (`node:sqlite`), bcryptjs |

Tayyor auth-servislar (Firebase Auth, Auth0, Clerk, Passport) **ishlatilmagan**: sessiyalar, CSRF, OAuth 2.0 + PKCE, id_token tekshiruvi, TOTP, RBAC/ABAC — barchasi loyiha kodida.

## Ishga tushirish

```bash
git clone <repo-url> it-helpdesk
cd it-helpdesk
npm install

# Sozlamalar
copy .env.example .env          # Windows  (Linux/macOS: cp .env.example .env)
# .env ni oching va to'ldiring:
#   APP_SECRET           — node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
#   GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET — pastdagi bo'limga qarang
#   SEED_DEMO_PASSWORD   — demo foydalanuvchilar paroli (kamida 10 belgi)

npm run seed     # rollar, demo foydalanuvchilar va tiketlar
npm start        # http://localhost:3000
npm test         # 116 ta avtomatik test (T1–T12 va boshqalar)
```

### Demo foydalanuvchilar

| Email | Rol |
|---|---|
| `admin@helpdesk.local` | Administrator |
| `senior@helpdesk.local` | Katta texnik |
| `tech1@helpdesk.local`, `tech2@helpdesk.local` | Texnik |
| `user1@helpdesk.local`, `user2@helpdesk.local` | Foydalanuvchi |

Parol — `.env` dagi `SEED_DEMO_PASSWORD` (bo‘sh bo‘lsa `npm run seed` tasodifiy parol yaratib, bir marta ko‘rsatadi).

### Google OAuth sozlash

1. [Google Cloud Console](https://console.cloud.google.com/) → yangi loyiha.
2. **APIs & Services → OAuth consent screen** → External, ilova nomi, o‘z emailingiz; *Test users* ga Google akkauntingizni qo‘shing.
3. **Credentials → Create credentials → OAuth client ID → Web application**.
4. **Authorized redirect URIs**: `http://localhost:3000/auth/google/callback`
5. Client ID va Client secret ni `.env` ga yozing. `client_secret` hech qachon kodga yoki repozitoriyga yozilmaydi (D2).

### Pochta

`SMTP_HOST` bo‘sh bo‘lsa, email tasdiqlash va parol tiklash xatlari `data/outbox/` papkasiga `.txt` fayl sifatida yoziladi (dev rejim). Haqiqiy pochta uchun `.env` da SMTP sozlamalarini kiriting.

## Talablar va ularning amalga oshirilishi

| Talab | Qayerda | Test |
|---|---|---|
| A1 Ro‘yxatdan o‘tish va kirish | `src/routes/auth.js` | `auth.test.js` |
| A2 bcrypt cost 12 | `src/security/password.js`, `src/config.js` | `unit.test.js`, `auth.test.js` |
| A3 Parol siyosati (≥10, keng tarqalgan parollar) | `password.js`, `common-passwords.txt` | `unit.test.js` |
| A4 Google: Authorization Code + PKCE, `openid email profile` | `src/security/google-oidc.js`, `src/routes/google.js` | `T8` |
| A5 id_token: JWKS imzo, iss, aud, exp, nonce, email_verified | `verifyIdToken()` | `T9`, `unit.test.js` |
| A6 state CSRF’ga qarshi | `routes/google.js` callback | `T8` |
| A7 Akkauntlarni xavfsiz bog‘lash | `routes/google.js`, `/auth/google/link` | `auth.test.js` A7 |
| A8 Brute-force: 5 xato → 15 daqiqa blok | `src/security/throttle.js` | `T5` |
| A9 TOTP + zaxira kodlar | `src/security/totp.js`, `routes/account.js` | `auth.test.js` A9 |
| A10 Parolni tiklash: bir martalik, 15 daqiqa, oshkor qilmaydi | `routes/auth.js` | `auth.test.js` A10 |
| B1 HttpOnly, Secure, SameSite=Lax | `src/security/session.js` | `T6` |
| B2 Kirishdan keyin sessiya ID yangilanadi | `session.regenerate()`, `auth-service.js` | `T6` |
| B3 Idle (30 daq) va absolyut (8 soat) muddat | `session.js` | `T7` |
| B4 Server tomonida logout, barcha qurilmalardan chiqish | `routes/auth.js`, `routes/account.js` | `T7` |
| B5 JWT | Ishlatilmaydi — server sessiyalari (`docs/04`) | — |
| C1 Rollar va ruxsatlar matritsasi | `src/db/rbac-seed.js`, `docs/01-tahlil.md` | — |
| C2 Har bir endpoint serverda, deny by default | `src/authz/rbac.js` | `routes.test.js`, `T2` |
| C3 Obyekt darajasidagi tekshiruv (IDOR) | `src/authz/policies.js`, `routes/tickets.js` | `T1`, `T3` |
| C4 ABAC: texnik faqat o‘ziga biriktirilgan tiketni yopadi | `canCloseTicket()` | `T12` |
| C5 Admin paneli; o‘z rolini oshirib bo‘lmaydi | `src/routes/admin.js` | `T2` |
| D1 Audit: kirish, chiqish, xato, rol, rad etish | `src/audit/audit.js`, `audit_log` | `auth.test.js` D1 |
| D2 Jurnalda maxfiy ma’lumot yo‘q; sirlar `.env` da | `redact()`, `.gitignore`, `.env.example` | `auth.test.js` D2 |
| Variant: impersonation, banner, ikkala ID | `routes/admin.js`, `views/partials/header.ejs`, `rbac.loadUser` | `T12 → Impersonation` |

## Hujjatlar

* [docs/01-tahlil.md](docs/01-tahlil.md) — subyektlar, obyektlar, ruxsatlar matritsasi, ABAC qoidasining formal yozuvi
* [docs/02-oqimlar.md](docs/02-oqimlar.md) — autentifikatsiya oqimlari sxemalari (ro‘yxatdan o‘tish, parol, Google + PKCE, 2FA, tiklash, impersonation)
* [docs/03-db-sxema.md](docs/03-db-sxema.md) — ER diagramma
* [docs/04-xavfsizlik-testlari.md](docs/04-xavfsizlik-testlari.md) — T1–T12 natijalari, qo‘lda takrorlash, tuzatishlar
* [docs/05-nazorat-savollari.md](docs/05-nazorat-savollari.md) — nazorat savollariga javoblar

## Loyiha tuzilmasi

```
src/
  app.js, server.js, config.js
  db/            schema.sql, rbac-seed.js (ruxsatlar matritsasi), seed.js
  security/      session.js, csrf.js, password.js, totp.js, google-oidc.js, throttle.js, redirect.js
  authz/         rbac.js (RBAC + deny by default), policies.js (ABAC / IDOR)
  audit/         audit.js (hash chain, redact)
  services/      auth-service.js
  routes/        auth.js, google.js, account.js, tickets.js, admin.js
  views/         EJS shablonlar
test/            unit, auth, security (T1–T12), routes
docs/            hisobot uchun materiallar
```
