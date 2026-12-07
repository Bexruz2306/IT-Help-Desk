# 4-bosqich. Xavfsizlik testlari (T1–T12)

Barcha testlar **faqat o‘z tizimimizga** (localhost yoki xotiradagi test bazasi) nisbatan o‘tkazildi.

Ikki xil dalil bor:

1. **Avtomatlashtirilgan testlar** — `pytest -v` (FastAPI TestClient). Har bir ssenariy `backend/tests/test_security.py` da alohida `TestT…` sinfi yoki `test_t…` funksiyasi. To‘liq natija: [`test-natijalari.txt`](test-natijalari.txt).
2. **Qo‘lda takrorlash** — quyidagi brauzer DevTools / curl buyruqlari himoyada o‘qituvchi so‘raganda jonli ko‘rsatish uchun.

Demo foydalanuvchilar (`python -m app.seed`): `admin@`, `senior@`, `tech1@`, `tech2@`, `user1@`, `user2@` (`helpdesk.local` domeni).
Seed tiketlari: **#1** user1 → tech1 (ochiq), **#2** user1 → tech2 (jarayonda), **#3** user2 (biriktirilmagan), **#4** user2 → tech1.

## Natijalar jadvali

| № | Ssenariy | Qanday tekshirildi | Kutilgan natija | Haqiqiy natija | Dalil |
|---|---|---|---|---|---|
| T1 | IDOR | user2 sessiyasi bilan `GET /tickets/1` (user1 tiketi); `POST /tickets/1/comments` | 403 yoki 404 | **403**, `authz.denied` (target `ticket:1`) auditda; ro‘yxatda #1 ko‘rinmaydi | `T1 — IDOR` (4 test) |
| T2 | Vertikal huquq oshirish | user1 bilan `/admin/users`, `/admin/audit`, `/admin/sessions`, `POST /admin/users/5/roles role=admin` | 403, auditga yoziladi | **403**, `authz.denied` + `required: admin:roles:manage`; rol o‘zgarmadi | `T2` (8 test) |
| T3 | Gorizontal huquq oshirish | user2 → user1 tiketini tahrirlash/bekor qilish; tech2 → tech1 tiketi; boshqa foydalanuvchi sessiyasini bekor qilish | 403 | **403**, ma’lumot o‘zgarmadi | `T3` (4 test) |
| T4 | Mass assignment | `POST /account/profile` ga `role=admin`, `email`, `is_blocked`; tiket yaratishda `status=closed`, `assignee_id`, `created_by` | Maydon e’tiborsiz | Faqat `display_name` / ruxsat etilgan maydonlar saqlandi; `ignoredFields` auditda | `T4` (2 test) |
| T5 | Brute-force | 10 ta ketma-ket noto‘g‘ri parol | Bloklash yoki kechikish | 1–5: **401**, 6–10: **429**; to‘g‘ri parol ham 15 daqiqa qabul qilinmaydi; mavjud bo‘lmagan email ham bir xil bloklanadi | `T5` (2 test) |
| T6 | Session fixation | Kirishdan oldingi va keyingi `hd_sid` solishtirildi; eski ID bilan so‘rov | ID o‘zgaradi | ID **o‘zgardi**, eski ID → **401** | `T6` (2 test) |
| T7 | Logout’dan keyin sessiya | Logout’dan keyin eski cookie bilan `GET /tickets`; “barcha qurilmalardan chiqish”; idle/absolyut muddat | 401, login sahifasi | **401** `unauthenticated` (React → login sahifasi); barcha qurilmalar chiqdi | `T7` (4 test) |
| T8 | OAuth state | Callback’ga state’siz, boshqa state bilan, hujumchi sessiyasining state’i bilan, qayta ishlatilgan state bilan | Kirish rad etiladi | `/login?error=state_mismatch` ga qaytariladi, token almashtirilmadi | `T8` (5 test) |
| T9 | Soxta id_token | Imzosi buzilgan, boshqa kalit, boshqa `aud`, boshqa `iss`, eskirgan `exp`, boshqa `nonce`, `email_verified=false`, `alg=none` | Kirish rad etiladi | Hammasi `/login?error=id_token_…` ga qaytariladi, sessiya ochilmadi | `T9` (8 test) + `verify_id_token` unit (12 test) |
| T10 | Open redirect | `next=https://evil.com`, `//evil.com`, `/\evil.com`, `javascript:`, `/%2F%2Fevil.com`; `redirect_uri=https://evil.com` | Faqat oq ro‘yxatdagi manzillar | Hammasi → `/dashboard`; `redirect_uri` faqat `.env` dan | `T10` (10 test) |
| T11 | CSRF | Tokensiz rol o‘zgartirish; to‘g‘ri token + `Origin: evil`; noto‘g‘ri token; tokensiz login | So‘rov rad etiladi | **403**, `csrf.rejected` auditda | `T11` (4 test) |
| T12 | Variant qoidasini chetlab o‘tish | tech2 → tech1 tiketini yopish; katta texnik → biriktirilmagan; `assignee_id` qo‘shib yuborish; qayta biriktirilgandan keyin eski texnik; impersonation’dan admin panelga kirish; boshqa admin nomidan kirish; parolsiz impersonation | Qoida buzilmaydi | Hammasi **403**/401; ijobiy holat (tech1 o‘z tiketini yopadi) ishlaydi; impersonation auditida ikkala ID | `T12` (12 test) |

## Qo‘lda takrorlash (himoya uchun)

Backend `uvicorn app.server:app --port 8000`, frontend `npm run dev` → `http://localhost:5173`. Quyidagi buyruqlar brauzer DevTools → **Console** da (tizimga kirilgan holda) bajariladi. Yordamchi funksiya (CSRF tokenni oladi va so‘rov yuboradi):

```js
const call = async (method, url, body) => {
  const { csrf } = await (await fetch('/api/auth/me')).json();
  const r = await fetch(url, { method, headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: body && JSON.stringify(body) });
  return [r.status, await r.json()];
};
```

### T1 — IDOR
1. `user2@helpdesk.local` bilan kiring.
2. Manzil satriga `http://localhost:5173/tickets/1` yozing → **🚫 Ruxsat yo‘q** (API: `GET /api/tickets/1` → 403).
3. Admin → Audit jurnali → `authz.denied`, obyekt `ticket:1`, sabab `not_owner_or_assignee`.

### T2 — Vertikal
`user1` bilan: `await call('POST', '/api/admin/users/5/roles', {role: 'admin', action: 'grant'})` → `[403, {error: 'forbidden'}]`.

### T3 — Gorizontal
`user2` bilan (u ham `user` rolida, lekin #1 tiket `user1` niki):
```js
await call('PATCH', '/api/tickets/1', {title: 'Buzildi', description: 'Boshqa odam tiketini o‘zgartirish urinishi', category: 'other', priority: 'low'})  // → [403, …]
await call('POST', '/api/tickets/1/cancel')                                                                                                     // → [403, …]
```
Tiket #1 sarlavhasi o‘zgarmaydi (`user1` bilan kirib tekshiring). Xuddi shunday `tech2` bilan `http://localhost:5173/tickets/1` → **🚫 Ruxsat yo‘q** (u tech1 ga biriktirilgan). Auditda `authz.denied`.

### T4 — Mass assignment
`await call('PATCH', '/api/account/profile', {displayName: 'Test Ism', role: 'admin', email: 'x@evil.com'})` → 200, lekin rol va email o‘zgarmaydi; auditda `ignoredFields: ["email","role"]`.

### T5 — Brute-force
Login sahifasida 6 marta noto‘g‘ri parol kiriting → “Juda ko‘p muvaffaqiyatsiz urinish. 15 daqiqadan so‘ng…”. Auditda `auth.lockout`.

### T6 — Session fixation
DevTools → Application → Cookies → `hd_sid` qiymatini login’dan **oldin** va **keyin** yozib oling — ular farq qiladi.

### T7 — Logout
```powershell
# logout'dan oldin olingan cookie bilan (Secure cookie http orqali yuborilishi uchun to'g'ridan-to'g'ri backendga):
curl.exe -i -b "hd_sid=<ESKI_SID>" http://localhost:8000/api/tickets     # HTTP/1.1 401 {"error":"unauthenticated"}
```

### T8 — OAuth state
“Google orqali davom etish” tugmasini bosing, Google sahifasi ochilganda brauzerda qo‘lda oching:
`http://localhost:5173/api/auth/google/callback?code=abc&state=soxta` → login sahifasiga qaytadi: “Xavfsizlik tekshiruvi (state) muvaffaqiyatsiz”.

### T9 — Soxta id_token
Avtomatik test orqali ko‘rsatiladi (`pytest -k t9 -v`): test o‘z RSA kaliti bilan imzolangan soxta tokenlarni callback’ga beradi. Kod: `backend/app/security/google_oidc.py` → `verify_id_token()`.

### T10 — Open redirect
`http://localhost:5173/login?next=https://evil.com` → kirgandan keyin `/dashboard` ga o‘tadi, `evil.com` ga emas.

### T11 — CSRF
Boshqa sahifadan (masalan, `file:///.../evil.html`) admin rol o‘zgartirish so‘rovini yuboring:
```html
<script>
fetch('http://localhost:5173/api/admin/users/5/roles', { method: 'POST', credentials: 'include',
  headers: { 'Content-Type': 'text/plain' }, body: '{"role":"admin","action":"grant"}' });
</script>
```
Natija: **403** (SameSite=Lax tufayli cookie yuborilmaydi; yuborilganda ham `X-CSRF-Token` va `Origin` tekshiruvi rad etadi, auditda `csrf.rejected`).

### T12 — ABAC
`tech2@helpdesk.local` bilan: `await call('POST', '/api/tickets/1/close', {resolution: 'test', assignee_id: 4})` → `[403, …]`; auditda `abac_not_assignee`.

### Variant — Impersonation
Admin → Foydalanuvchilar → `user1` → **Foydalanuvchi nomidan kirish** (sabab + parol). Ekranda sariq banner va qolgan vaqt; tiketga izoh yozing → Audit jurnalida yozuv sariq rangda, `user_id` = user1, `impersonator_id` = admin.

## Topilgan kamchiliklar va tuzatishlar (oldin / keyin)

### a) Ishlab chiqishda topilgan va tuzatilgan xatolar

| № | Kamchilik | Oldin | Keyin |
|---|---|---|---|
| 1 | 2FA kodini terib chiqishdan keyin akkaunt bloklanmasdi | `throttle.fail(key, 1)` yangi yozuvda `locked_until` ni `NULL` qoldirardi — 5 ta xato 2FA kodidan keyin parol bilan darhol qayta boshlash mumkin edi | Birinchi yozuvda ham limit tekshiriladi, `locked_until = now + 15 min` (`backend/app/security/throttle.py`); test: “5 ta noto‘g‘ri 2FA kodidan keyin akkaunt bloklanadi” |
| 2 | Bekor qilingan cookie bilan kelgan brauzerda yangi sessiya saqlanmasdi | Eski/noma’lum `hd_sid` bilan login sahifasi ochilganda sessiya “destroyed” holatida qolib, CSRF token saqlanmas va login “CSRF xato” berardi | `Session.set()` bekor qilingan sessiya o‘rniga yangi ID bilan anonim sessiya ochadi (`backend/app/security/session.py`) |
| 3 | “Deny by default” testi hech narsani tekshirmasdi (Python’ga ko‘chirishda) | FastAPI’ning yangi versiyasida `include_router` marshrutlarni ichma-ich o‘ramda saqlaydi; test `app.routes` dan 0 ta marshrut topib, bo‘sh ro‘yxat ustida “o‘tib ketardi” — himoyasiz marshrut qo‘shilsa ham sezilmasdi | Test o‘ramlarni rekursiv ochadi va kamida 35 ta marshrut topilishini talab qiladi (`backend/tests/test_routes.py`); hozir 47 ta `/api` marshrut tekshiriladi |
| 4 | Haqiqiy SMTP yoqilganda parolni tiklash email mavjudligini oshkor qilardi (A10) | Xat so‘rov ichida yuborilardi: faqat **mavjud** email uchun javob Gmail’ga ulanish vaqtiga (~1–2 s) sekinlashar, SMTP xatosida esa **500** qaytarardi; mavjud bo‘lmagan email uchun doim tez **200** | Xat alohida oqimda yuboriladi, SMTP xatosi faqat server jurnaliga (matnsiz, tokensiz) yoziladi; javob vaqti va kodi har doim bir xil (`backend/app/mailer.py`); test: `TestMailer` |

> Himoyagacha o‘zingiz ham tizimni sinab, topgan kamchiliklaringizni shu jadvalga qo‘shing (skrinshot bilan).

### b) Loyihalash bosqichida oldindan bartaraf etilgan xavflar

| № | Xavf | Zaif yechim qanday bo‘lardi | Tizimdagi yechim |
|---|---|---|---|
| 4 | Javob vaqti orqali email mavjudligini aniqlash | bcrypt faqat foydalanuvchi topilsa ishlaydi — mavjud bo‘lmagan email uchun javob tezroq | Foydalanuvchi bo‘lmasa ham soxta bcrypt xeshi bilan solishtiriladi (`verify_password`) |
| 5 | Ro‘yxatdan o‘tish/parol tiklash orqali email mavjudligini aniqlash | “Bu email band” / “Bunday email yo‘q” xabarlari | Har doim bir xil javob; egasiga ogohlantirish xati |
| 6 | Pre-account takeover (A7) | Bir xil email bo‘lsa avtomatik bog‘lash — hujumchi qurbon emaili bilan oldindan ochgan akkauntiga parol bilan kirishda davom etadi | Tasdiqlanmagan akkauntda Google egasiga ustunlik (parol/2FA/sessiyalar o‘chiriladi); tasdiqlanganida esa mavjud parol so‘raladi |
| 7 | ABAC tekshiruvi va yozuv orasidagi poyga (TOCTOU) | Tekshiruvdan keyin oddiy `UPDATE ... WHERE id = ?` | `UPDATE ... WHERE id = ? AND assignee_id = ? AND status IN (...)` |

## Cheklovlar va yaxshilash yo‘llari

* Brute-force hisoblagichlari SQLite’da — bir nechta server nusxasida markaziy (Redis) saqlash kerak bo‘ladi.
* Pochta dev rejimda faylga yoziladi; production’da SMTP (`.env`) sozlanadi.
* `Secure` cookie atributi `COOKIE_SECURE=true` da qo‘yiladi; production’da HTTPS (reverse proxy) majburiy.
* JWT ishlatilmagan (B5 shartli): server tomonidagi sessiyalar darhol bekor qilinadi, shuning uchun refresh token rotatsiyasi kerak emas.
* Audit xesh-zanjiri bazani to‘liq qayta yozgan hujumchini to‘xtatmaydi — buning uchun oxirgi xeshni tashqi tizimga (WORM storage, SIEM) davriy yuborish kerak.
