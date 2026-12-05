# 6. Internetga joylash: Netlify (frontend) + Render (backend)

## Arxitektura

```
 Foydalanuvchi brauzeri
        │  https://it-helpdesk.netlify.app        (bitta domen)
        ▼
 ┌──────────────── Netlify ────────────────┐
 │  /, /login, /tickets ...  → React (dist) │
 │  /api/*  ── proksi + x-nf-sign imzosi ───┼──►  Render: FastAPI (Python)  ──  SQLite
 └──────────────────────────────────────────┘      https://it-helpdesk-api.onrender.com
```

**Nima uchun proksi?** Brauzer faqat Netlify domeni bilan ishlaydi. Shuning uchun sessiya cookie’si (`HttpOnly; Secure; SameSite=Lax`), CSRF token va `Origin` tekshiruvi lokal muhitdagidek o‘zgarishsiz ishlaydi, CORS ham kerak bo‘lmaydi.

**Nima uchun imzo?** Netlify har bir proksi so‘roviga `NETLIFY_PROXY_SECRET` bilan HS256 imzolangan `x-nf-sign` sarlavhasini qo‘shadi. Backend (`backend/app/security/proxy.py`) imzosiz so‘rovlarni **403** bilan rad etadi. Bu ikki narsani beradi:
- `onrender.com` manziliga to‘g‘ridan-to‘g‘ri murojaat qilib bo‘lmaydi;
- `X-Forwarded-For` faqat imzo to‘g‘ri bo‘lgandagina hisobga olinadi, shuning uchun soxta IP bilan brute-force cheklovini aylanib o‘tib bo‘lmaydi.

Testlar: `backend/tests/test_proxy.py`.

Repozitoriydagi tayyor fayllar:

| Fayl | Vazifasi |
|---|---|
| `netlify.toml` | Frontend build, `/api/*` proksi (imzoli), SPA yo‘naltirish, xavfsizlik sarlavhalari |
| `render.yaml` | Backend: Python 3.12, `pip install`, seed + uvicorn, health-check, muhit o‘zgaruvchilari |

---

## 0-qadam. Tayyorgarlik

1. Kod GitHub’da bo‘lishi kerak (`git push -u origin main`).
2. Ikkita maxfiy qiymat yarating va **hech qayerga commit qilmang**:
   ```powershell
   py -c "import secrets; print(secrets.token_hex(32))"   # NETLIFY_PROXY_SECRET
   ```
   `SEED_DEMO_PASSWORD` uchun lokaldagidan **boshqa**, kamida 10 belgili kuchli parol tanlang. Ochiq saytda demo parol hamma uchun xavfli.

## 1-qadam. Backend → Render

1. https://render.com → GitHub bilan kiring.
2. **New → Blueprint** → `IT-Help-Desk` repozitoriyini tanlang. Render `render.yaml` ni o‘zi topadi.
3. Render so‘raydigan qiymatlar:

   | Kalit | Qiymat |
   |---|---|
   | `BASE_URL` | `https://<sayt-nomi>.netlify.app`. Hali bilmasangiz, vaqtincha `https://example.com` yozing; 3-qadamda tuzatiladi |
   | `NETLIFY_PROXY_SECRET` | 0-qadamdagi qiymat |
   | `SEED_DEMO_PASSWORD` | 0-qadamdagi parol |
   | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | 4-qadam; hozircha bo‘sh qoldirsa bo‘ladi |
   | `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS` | 5-qadam; hozircha bo‘sh qoldirsa bo‘ladi |

   `APP_SECRET` ni Render o‘zi tasodifiy yaratadi.
4. **Apply** bosing. Deploy tugagach backend manzilini oling, masalan `https://it-helpdesk-api.onrender.com`.
5. Tekshiring:
   - `https://it-helpdesk-api.onrender.com/api/health` → `{"ok":true}`;
   - `https://it-helpdesk-api.onrender.com/api/auth/me` → **403**. Bu to‘g‘ri: backendga to‘g‘ridan-to‘g‘ri murojaat yopiq.

> Agar Render `it-helpdesk-api` nomini band deb boshqa nom bergan bo‘lsa, manzil boshqacha bo‘ladi. Uni 2-qadamda `netlify.toml` ga yozasiz.

## 2-qadam. Frontend → Netlify

1. `netlify.toml` dagi backend manzili o‘zingiznikiga mos ekanini tekshiring:
   ```toml
   to = "https://it-helpdesk-api.onrender.com/api/:splat"
   ```
   O‘zgartirgan bo‘lsangiz, commit + push qiling.
2. https://app.netlify.com → **Add new site → Import an existing project → GitHub** → `IT-Help-Desk`.
   Build sozlamalari `netlify.toml` dan avtomatik olinadi: base `frontend`, buyruq `npm ci && npm run build`, papka `dist`.
3. **Deploy** dan oldin yoki keyin: **Site configuration → Environment variables → Add variable**:
   - Key: `NETLIFY_PROXY_SECRET`
   - Value: 0-qadamdagi qiymat (Render’dagi bilan **aynan bir xil**)
   - Scopes: **Runtime** belgilangan bo‘lishi **shart**. Usiz imzo qo‘shilmaydi va hamma so‘rov 403 oladi.
4. **Deploys → Trigger deploy → Deploy site**.
5. Sayt nomini o‘zgartirish ixtiyoriy: **Site configuration → Change site name**, masalan `it-helpdesk-bexruz` → `https://it-helpdesk-bexruz.netlify.app`.

## 3-qadam. Ikkalasini bog‘lash

1. Render → servis → **Environment** → `BASE_URL` = Netlify manzilingiz (oxirida `/` siz), masalan `https://it-helpdesk-bexruz.netlify.app` → **Save, rebuild and deploy**.
   `BASE_URL` muhim: `Origin` tekshiruvi (CSRF) va xatlardagi havolalar shundan olinadi. Noto‘g‘ri bo‘lsa, kirish **403 csrf** beradi.
2. Saytni oching → `admin@helpdesk.local` + `SEED_DEMO_PASSWORD` bilan kiring.

## 4-qadam. Google orqali kirish (ixtiyoriy)

Google Cloud Console → **Credentials** → OAuth client:
- **Authorized JavaScript origins:** `https://<sayt>.netlify.app`
- **Authorized redirect URIs:** `https://<sayt>.netlify.app/api/auth/google/callback`

So‘ng Render → Environment → `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` → saqlang.
*OAuth consent screen* “Testing” holatida bo‘lsa, faqat *Test users* ro‘yxatidagi akkauntlar kira oladi.

## 5-qadam. Pochta (ro‘yxatdan o‘tish va parol tiklash uchun)

Serverda SMTP sozlanmasa, xatlar server diskidagi faylga yoziladi va **foydalanuvchiga yetib bormaydi**. Bu holda yangi ro‘yxatdan o‘tgan foydalanuvchi emailini tasdiqlay olmaydi. Demo foydalanuvchilar esa oldindan tasdiqlangan, ular kira oladi.

Gmail orqali sozlash:
1. Google akkaunt → **Security → 2-Step Verification** yoqing → **App passwords** → yangi parol (16 belgi).
2. Render → Environment:

   | Kalit | Qiymat |
   |---|---|
   | `SMTP_HOST` | `smtp.gmail.com` |
   | `SMTP_USER` | `sizning@gmail.com` |
   | `SMTP_PASS` | App password |
   | `MAIL_FROM` | `IT Help Desk <sizning@gmail.com>` (qo‘shimcha kalit sifatida qo‘shing) |

   Port: 587, STARTTLS (standart).

## Muhim cheklovlar (bepul tariflar)

| Cheklov | Ta’siri | Yechim |
|---|---|---|
| Render free 15 daqiqa harakatsizlikdan keyin “uxlaydi”, uyg‘onishi ~50 soniya | Netlify proksi 26 soniyadan keyin uziladi, birinchi so‘rov xato berishi mumkin | Ko‘rsatishdan oldin `https://<backend>.onrender.com/api/health` ni ochib, backendni uyg‘oting; keyin saytni yangilang |
| Render free’da disk vaqtinchalik | Qayta ishga tushganda yoki deploy’da SQLite bazasi **o‘chadi**: yangi ro‘yxatdan o‘tganlar, tiketlar, audit yo‘qoladi. Demo foydalanuvchilar har safar seed orqali qayta yaratiladi | Doimiy saqlash uchun Render **Starter** + *Persistent Disk* (`/var/data`, `DB_FILE=/var/data/helpdesk.db`) yoki Railway Volume |
| `APP_SECRET` o‘zgarsa | Saqlangan TOTP sirlarini ochib bo‘lmaydi | `APP_SECRET` ni o‘zgartirmang |

## Tekshirish ro‘yxati (deploy’dan keyin)

- [ ] `https://<sayt>.netlify.app` ochiladi, kirish sahifasida **Kirish / Ro‘yxatdan o‘tish** tablari bor
- [ ] Demo admin bilan kirish ishlaydi
- [ ] DevTools → Application → Cookies → `hd_sid`: **HttpOnly ✓, Secure ✓, SameSite=Lax**
- [ ] `https://<backend>.onrender.com/api/auth/me` → **403** (to‘g‘ridan-to‘g‘ri murojaat yopiq)
- [ ] Admin → Audit jurnalida IP manzil sizning haqiqiy IP’ingiz (Netlify serveri emas)
- [ ] `user2` bilan `/tickets/1` → “Ruxsat yo‘q” (T1)
- [ ] Impersonation: sariq banner chiqadi, auditda ikkala ID yoziladi

## Muammolar va yechimlar

| Belgi | Sabab | Yechim |
|---|---|---|
| Hamma API so‘rovi **403** “faqat sayt orqali…” | `NETLIFY_PROXY_SECRET` Netlify’da yo‘q, *Runtime* scope belgilanmagan yoki Render’dagidan farq qiladi | Ikkala joyda bir xil qiymat qo‘ying, Netlify’da qayta deploy qiling |
| Kirishda **403 csrf** | Render’dagi `BASE_URL` Netlify manziliga teng emas | `BASE_URL=https://<sayt>.netlify.app` (oxirida `/` siz) |
| **502 / 504** | Backend uxlayapti yoki ishga tushmagan | `/api/health` ni ochib kuting; Render → Logs ni ko‘ring |
| Kirgandan keyin darhol qayta login so‘raladi | Cookie saqlanmayapti (`http://` orqali ochilgan) | Faqat `https://` manzildan foydalaning |
| Google: `redirect_uri_mismatch` | Google Console’dagi URI noto‘g‘ri | `https://<sayt>.netlify.app/api/auth/google/callback` aynan shunday bo‘lsin |
| Netlify build xatosi | Node versiyasi yoki `package-lock.json` | `netlify.toml` → `NODE_VERSION = "20"`; `frontend/package-lock.json` repoda bo‘lsin |

## Xavfsizlik bo‘yicha eslatma

- Barcha sirlar (`APP_SECRET`, `NETLIFY_PROXY_SECRET`, `GOOGLE_CLIENT_SECRET`, `SMTP_PASS`, `SEED_DEMO_PASSWORD`) faqat Render/Netlify sozlamalarida turadi; repoda yo‘q (D2).
- `APP_ENV=production` da backend `APP_SECRET` siz ishga tushmaydi.
- Himoyadan keyin saytni o‘chirib qo‘yish yoki demo parolni almashtirish tavsiya etiladi.
