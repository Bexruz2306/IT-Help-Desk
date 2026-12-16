# IT Help Desk (tiketlar) — autentifikatsiya va avtorizatsiya

“Foydalanishlarni boshqarish” fanidan individual loyiha, **16-variant**.
Talaba: Baxranov B., guruh AMIT-KUN-AX-UZ-2402.

| | |
|---|---|
| Tizim | IT Help Desk (tiketlar) |
| Rollar | Foydalanuvchi, texnik, katta texnik, admin |
| ABAC qoidasi | Texnik faqat o‘ziga biriktirilgan tiketni yopadi |
| O‘ziga xos vazifa | Admin foydalanuvchi nomidan kirishi (impersonation): banner ko‘rsatiladi va auditda ikkala ID yoziladi |
| Backend | Python 3.12, **FastAPI**, SQLite (`sqlite3`), bcrypt, cryptography |
| Frontend | **React 19** + Vite, React Router |

## 🎬 Demo Video, Hisobot va Jonli Sayt

- ▶️ **[Demo videoni ko‘rish (MP4)](https://github.com/Bexruz2306/IT-Help-Desk/releases/tag/v1.0)**
- 📄 **[Loyiha hisoboti (PDF)](docs/IT_Help_Desk_hisobot.pdf)**
- 🌐 **Jonli sayt:** https://it-helpdesk-bexruz.netlify.app
Tayyor auth-servislar (Firebase Auth, Auth0, Clerk, Authlib, FastAPI-Users) **ishlatilmagan**: sessiyalar, CSRF, OAuth 2.0 + PKCE, id_token tekshiruvi, TOTP, RBAC/ABAC — barchasi loyiha kodida.

## Arxitektura

```
Brauzer ──► http://localhost:5173  (React SPA, Vite)
              │  /api/*  (proksi, bitta origin → cookie + CSRF)
              ▼
           FastAPI :8000 ── SecurityMiddleware: sessiya → foydalanuvchi/impersonation → CSRF → deny-by-default
              │                └─ har bir marshrut: Depends(require_permission(...)) + ABAC siyosatlari
              ▼
           SQLite (backend/data/helpdesk.db)
```

Sessiya — server tomonida saqlanadi, brauzerda faqat `HttpOnly; Secure; SameSite=Lax` cookie (`hd_sid`). React ilova tokenlarni `localStorage` da saqlamaydi; holatni o‘zgartiruvchi har bir so‘rov `X-CSRF-Token` sarlavhasi bilan yuboriladi.

## Ishga tushirish

Talab: Python 3.12+, Node.js 20+.

```powershell
git clone https://github.com/Bexruz2306/IT-Help-Desk.git
cd IT-Help-Desk

# 1) Sozlamalar
copy .env.example .env          # Linux/macOS: cp .env.example .env
#   APP_SECRET         — python -c "import secrets; print(secrets.token_hex(32))"
#   SEED_DEMO_PASSWORD — demo foydalanuvchilar paroli (kamida 10 belgi)
#   GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET — pastdagi bo'limga qarang

# 2) Backend
cd backend
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements.txt     # Linux/macOS: .venv/bin/pip ...
.venv\Scripts\python -m app.seed                  # rollar, demo foydalanuvchilar, tiketlar
.venv\Scripts\python -m uvicorn app.server:app --reload --port 8000

# 3) Frontend (yangi terminalda)
cd frontend
npm install
npm run dev                                       # http://localhost:5173
```

**VS Code’da:** `Ctrl+Shift+P` → *Tasks: Run Task* → **IT Help Desk: ishga tushirish** (backend va frontend parallel ishga tushadi).
API hujjati (Swagger): http://localhost:8000/api/docs

**Production:** `cd frontend && npm run build` — keyin FastAPI `frontend/dist` ni o‘zi beradi (bitta port, `BASE_URL` ni shu manzilga o‘zgartiring).

### Testlar

```powershell
cd backend
.venv\Scripts\python -m pytest -v      # 125 ta test: T1–T12, A1–A10, D1–D2, deny-by-default, Netlify proksi
```

### Demo foydalanuvchilar

| Email | Rol |
|---|---|
| `admin@helpdesk.local` | Administrator |
| `senior@helpdesk.local` | Katta texnik |
| `tech1@helpdesk.local`, `tech2@helpdesk.local` | Texnik |
| `user1@helpdesk.local`, `user2@helpdesk.local` | Foydalanuvchi |

Parol — `.env` dagi `SEED_DEMO_PASSWORD`. Yangi hisob ochish uchun kirish sahifasidagi **“Ro‘yxatdan o‘tish”** tabidan foydalaning.

### Google OAuth sozlash

1. [Google Cloud Console](https://console.cloud.google.com/) → yangi loyiha.
2. **APIs & Services → OAuth consent screen** → External, ilova nomi, o‘z emailingiz; *Test users* ga Google akkauntingizni qo‘shing.
3. **Credentials → Create credentials → OAuth client ID → Web application**.
4. **Authorized redirect URIs**: `http://localhost:5173/api/auth/google/callback`
5. Client ID va Client secret ni `.env` ga yozing. `client_secret` hech qachon kodga yoki repozitoriyga yozilmaydi (D2).

### Pochta

`SMTP_HOST` bo‘sh bo‘lsa, email tasdiqlash va parol tiklash xatlari `backend/data/outbox/` papkasiga `.txt` fayl sifatida yoziladi (dev rejim).

## Talablar va ularning amalga oshirilishi

| Talab | Qayerda (`backend/app/…`) | Test (`backend/tests/…`) |
|---|---|---|
| A1 Ro‘yxatdan o‘tish va kirish | `routers/auth.py`, frontend `pages/AuthPages.jsx` | `test_auth.py` |
| A2 bcrypt cost 12 | `security/password.py`, `config.py` | `test_unit.py`, `test_auth.py` |
| A3 Parol siyosati (≥10, keng tarqalgan parollar) | `password.py`, `common-passwords.txt` | `test_unit.py` |
| A4 Google: Authorization Code + PKCE, `openid email profile` | `security/google_oidc.py`, `routers/google.py` | T8 |
| A5 id_token: JWKS imzo, iss, aud, azp, exp, nonce, email_verified | `verify_id_token()` | T9, `test_unit.py` |
| A6 state CSRF’ga qarshi | `routers/google.py` callback | T8 |
| A7 Akkauntlarni xavfsiz bog‘lash | `routers/google.py`, `/api/auth/google/link` | `test_auth.py::TestAccountLinking` |
| A8 Brute-force: 5 xato → 15 daqiqa blok | `security/throttle.py` | T5 |
| A9 TOTP + zaxira kodlar | `security/totp.py`, `routers/account.py` | `test_auth.py::TestTotp` |
| A10 Parolni tiklash: bir martalik, 15 daqiqa, oshkor qilmaydi | `routers/auth.py` | `test_auth.py::TestPasswordReset` |
| B1 HttpOnly, Secure, SameSite=Lax | `security/session.py` | T6 |
| B2 Kirishdan keyin sessiya ID yangilanadi | `Session.regenerate()`, `auth_service.py` | T6 |
| B3 Idle (30 daq) va absolyut (8 soat) muddat | `session.py` | T7 |
| B4 Server tomonida logout, barcha qurilmalardan chiqish | `routers/auth.py`, `routers/account.py` | T7 |
| B5 JWT | Ishlatilmaydi — server sessiyalari (`docs/04`) | — |
| C1 Rollar va ruxsatlar matritsasi | `db/rbac_seed.py`, `docs/01-tahlil.md` | — |
| C2 Har bir endpoint serverda, deny by default | `main.py` middleware, `authz/rbac.py` | `test_routes.py`, T2 |
| C3 Obyekt darajasidagi tekshiruv (IDOR) | `authz/policies.py`, `routers/tickets.py` | T1, T3 |
| C4 ABAC: texnik faqat o‘ziga biriktirilgan tiketni yopadi | `can_close_ticket()` + shartli `UPDATE` | T12 |
| C5 Admin paneli; o‘z rolini oshirib bo‘lmaydi | `routers/admin.py`, frontend `pages/Admin.jsx` | T2 |
| D1 Audit: kirish, chiqish, xato, rol, rad etish | `audit.py`, `audit_log` (hash-zanjir) | `test_auth.py::TestAudit` |
| D2 Jurnalda maxfiy ma’lumot yo‘q; sirlar `.env` da | `redact()`, `.gitignore`, `.env.example` | `test_auth.py::TestAudit` |
| Variant: impersonation, banner, ikkala ID | `routers/admin.py`, `authz/rbac.py::load_user`, frontend `Layout.jsx` | T12 → `TestT12Impersonation` |

## Hujjatlar

* [docs/01-tahlil.md](docs/01-tahlil.md) — subyektlar, obyektlar, ruxsatlar matritsasi, ABAC qoidasining formal yozuvi
* [docs/02-oqimlar.md](docs/02-oqimlar.md) — autentifikatsiya oqimlari sxemalari
* [docs/03-db-sxema.md](docs/03-db-sxema.md) — ER diagramma
* [docs/04-xavfsizlik-testlari.md](docs/04-xavfsizlik-testlari.md) — T1–T12 natijalari, qo‘lda takrorlash, tuzatishlar
* [docs/05-nazorat-savollari.md](docs/05-nazorat-savollari.md) — nazorat savollariga javoblar
* [docs/06-deploy.md](docs/06-deploy.md) — internetga joylash: Netlify (frontend + domen) + Contabo VPS (backend, `deploy/contabo/`)
* [docs/test-natijalari.txt](docs/test-natijalari.txt) — `pytest -v` chiqishi

## Loyiha tuzilmasi

```
backend/
  app/
    main.py          FastAPI ilova, SecurityMiddleware (sessiya, CSRF, deny-by-default)
    server.py        uvicorn kirish nuqtasi;  seed.py — demo ma'lumotlar
    config.py, errors.py, audit.py (hash chain, redact), mailer.py, auth_service.py
    db/              schema.sql, rbac_seed.py (ruxsatlar matritsasi)
    security/        session.py, password.py, totp.py, google_oidc.py, throttle.py, redirect.py, crypto.py
    authz/           rbac.py (RBAC + require_permission), policies.py (ABAC / IDOR)
    routers/         auth.py, google.py, account.py, tickets.py, admin.py
  tests/             conftest.py, test_security.py (T1–T12), test_auth.py, test_unit.py, test_routes.py
frontend/
  src/
    main.jsx         marshrutlar;  api.js — fetch + CSRF;  auth.jsx — AuthContext
    Layout.jsx       sidebar + impersonation banneri
    pages/           AuthPages (Kirish / Ro'yxatdan o'tish / 2FA / tiklash), Dashboard, Tickets, Account, Admin
    styles.css, ui.jsx
docs/                hisobot uchun materiallar
```

> Loyihaning birinchi versiyasi Node.js/Express’da yozilgan edi (git tarixida saqlangan); keyin backend Python/FastAPI’ga, frontend React’ga ko‘chirildi.




##  Hisobot va Demo Video
- **Loyiha hisoboti (PDF):** [IT_Help_Desk_hisobot.pdf](docs/IT_Help_Desk_hisobot.pdf)
- **Demo video:** [demo_video.mp4](docs/demo_video.mp4)
