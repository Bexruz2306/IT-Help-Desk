# 4-bosqich. Xavfsizlik testlari (T1–T12)

Barcha testlar **faqat o‘z tizimimizga** (localhost yoki xotiradagi test bazasi) nisbatan o‘tkazildi.

Ikki xil dalil bor:

1. **Avtomatlashtirilgan testlar** — `npm test` (Node.js test runner + supertest). Har bir ssenariy `test/security.test.js` da alohida `describe('T…')` bloki. To‘liq natija: [`test-natijalari.txt`](test-natijalari.txt).
2. **Qo‘lda takrorlash** — quyidagi brauzer DevTools / curl buyruqlari himoyada o‘qituvchi so‘raganda jonli ko‘rsatish uchun.

Demo foydalanuvchilar (`npm run seed`): `admin@`, `senior@`, `tech1@`, `tech2@`, `user1@`, `user2@` (`helpdesk.local` domeni).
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
| T7 | Logout’dan keyin sessiya | Logout’dan keyin eski cookie bilan `GET /tickets`; “barcha qurilmalardan chiqish”; idle/absolyut muddat | 401, login sahifasi | **401** + login sahifasi; barcha qurilmalar chiqdi | `T7` (4 test) |
| T8 | OAuth state | Callback’ga state’siz, boshqa state bilan, hujumchi sessiyasining state’i bilan, qayta ishlatilgan state bilan | Kirish rad etiladi | **400** `state_mismatch`, token almashtirilmadi | `T8` (5 test) |
| T9 | Soxta id_token | Imzosi buzilgan, boshqa kalit, boshqa `aud`, boshqa `iss`, eskirgan `exp`, boshqa `nonce`, `email_verified=false`, `alg=none` | Kirish rad etiladi | Hammasi **401**, sessiya ochilmadi | `T9` (8 test) + `verifyIdToken` unit (12 test) |
| T10 | Open redirect | `next=https://evil.com`, `//evil.com`, `/\evil.com`, `javascript:`, `/%2F%2Fevil.com`; `redirect_uri=https://evil.com` | Faqat oq ro‘yxatdagi manzillar | Hammasi → `/dashboard`; `redirect_uri` faqat `.env` dan | `T10` (10 test) |
| T11 | CSRF | Tokensiz rol o‘zgartirish; to‘g‘ri token + `Origin: evil`; noto‘g‘ri token; tokensiz login | So‘rov rad etiladi | **403**, `csrf.rejected` auditda | `T11` (4 test) |
| T12 | Variant qoidasini chetlab o‘tish | tech2 → tech1 tiketini yopish; katta texnik → biriktirilmagan; `assignee_id` qo‘shib yuborish; qayta biriktirilgandan keyin eski texnik; impersonation’dan admin panelga kirish; boshqa admin nomidan kirish; parolsiz impersonation | Qoida buzilmaydi | Hammasi **403**/401; ijobiy holat (tech1 o‘z tiketini yopadi) ishlaydi; impersonation auditida ikkala ID | `T12` (12 test) |

## Qo‘lda takrorlash (himoya uchun)

Server: `npm start` → `http://localhost:3000`. Cookie qiymatini brauzer DevTools → Application → Cookies → `hd_sid` dan olish mumkin. PowerShell’da `curl.exe` ishlating.

### T1 — IDOR
1. `user2@helpdesk.local` bilan kiring.
2. Manzil satriga `http://localhost:3000/tickets/1` yozing → **403 Ruxsat yo‘q**.
3. Admin → Audit jurnali → `authz.denied`, obyekt `ticket:1`, sabab `not_owner_or_assignee`.

### T2 — Vertikal
```bash
curl -i -b "hd_sid=<USER1_SID>" http://localhost:3000/admin/users        # 403
```

### T4 — Mass assignment
DevTools → Elements’da profil formasiga `<input name="role" value="admin">` qo‘shib yuboring → rol o‘zgarmaydi, auditda `ignoredFields: ["role"]`.

### T5 — Brute-force
Login sahifasida 6 marta noto‘g‘ri parol kiriting → “Juda ko‘p muvaffaqiyatsiz urinish. 15 daqiqadan so‘ng…”. Auditda `auth.lockout`.

### T6 — Session fixation
DevTools’da `hd_sid` qiymatini login’dan **oldin** va **keyin** yozib oling — ular farq qiladi.

### T7 — Logout
```bash
# logout'dan oldin olingan cookie bilan:
curl -i -b "hd_sid=<ESKI_SID>" http://localhost:3000/tickets            # HTTP/1.1 401 + login sahifasi
```

### T8 — OAuth state
“Google bilan kirish” tugmasini bosing, Google sahifasi ochilganda brauzerda qo‘lda oching:
`http://localhost:3000/auth/google/callback?code=abc&state=soxta` → **400 state parametri mos emas**.

### T9 — Soxta id_token
Avtomatik test orqali ko‘rsatiladi (`npm test -- --test-name-pattern="T9"`): test o‘z RSA kaliti bilan imzolangan soxta tokenlarni callback’ga beradi. Kod: `src/security/google-oidc.js` → `verifyIdToken()`.

### T10 — Open redirect
`http://localhost:3000/login?next=https://evil.com` → kirgandan keyin `/dashboard` ga o‘tadi, `evil.com` ga emas.

### T11 — CSRF
Boshqa sahifadan (masalan, `file:///.../evil.html`) admin rol o‘zgartirish formasini yuboring:
```html
<form method="post" action="http://localhost:3000/admin/users/5/roles">
  <input name="role" value="admin"><input name="action" value="grant">
</form><script>document.forms[0].submit()</script>
```
Natija: **403** (SameSite=Lax tufayli cookie umuman yuborilmaydi; yuborilganda ham CSRF token va Origin tekshiruvi rad etadi).

### T12 — ABAC
`tech2@helpdesk.local` bilan kiring, `/tickets/1` ga bevosita POST yuboring (DevTools → Console):
```js
fetch('/tickets/1/close', {method:'POST', headers:{'content-type':'application/x-www-form-urlencoded'},
  body:'resolution=test&_csrf=' + document.querySelector('[name=_csrf]').value}).then(r => r.status)  // 403
```

## Topilgan kamchiliklar va tuzatishlar (oldin / keyin)

### a) Ishlab chiqishda topilgan va tuzatilgan xatolar

| № | Kamchilik | Oldin | Keyin |
|---|---|---|---|
| 1 | 2FA kodini terib chiqishdan keyin akkaunt bloklanmasdi | `throttle.fail(key, 1)` yangi yozuvda `locked_until` ni `NULL` qoldirardi — 5 ta xato 2FA kodidan keyin parol bilan darhol qayta boshlash mumkin edi | Birinchi yozuvda ham limit tekshiriladi, `locked_until = now + 15 min` (`src/security/throttle.js`); test: “5 ta noto‘g‘ri 2FA kodidan keyin akkaunt bloklanadi” |
| 2 | Bekor qilingan cookie bilan kelgan brauzerda yangi sessiya saqlanmasdi | Eski/noma’lum `hd_sid` bilan login sahifasi ochilganda sessiya “destroyed” holatida qolib, CSRF token saqlanmas va login “CSRF xato” berardi | `Session.set()` bekor qilingan sessiya o‘rniga yangi ID bilan anonim sessiya ochadi (`src/security/session.js`) |

> Himoyagacha o‘zingiz ham tizimni sinab, topgan kamchiliklaringizni shu jadvalga qo‘shing (skrinshot bilan).

### b) Loyihalash bosqichida oldindan bartaraf etilgan xavflar

| № | Xavf | Zaif yechim qanday bo‘lardi | Tizimdagi yechim |
|---|---|---|---|
| 3 | Javob vaqti orqali email mavjudligini aniqlash | bcrypt faqat foydalanuvchi topilsa ishlaydi — mavjud bo‘lmagan email uchun javob tezroq | Foydalanuvchi bo‘lmasa ham soxta bcrypt xeshi bilan solishtiriladi (`verifyPassword`) |
| 4 | Ro‘yxatdan o‘tish/parol tiklash orqali email mavjudligini aniqlash | “Bu email band” / “Bunday email yo‘q” xabarlari | Har doim bir xil javob; egasiga ogohlantirish xati |
| 5 | Pre-account takeover (A7) | Bir xil email bo‘lsa avtomatik bog‘lash — hujumchi qurbon emaili bilan oldindan ochgan akkauntiga parol bilan kirishda davom etadi | Tasdiqlanmagan akkauntda Google egasiga ustunlik (parol/2FA/sessiyalar o‘chiriladi); tasdiqlanganida esa mavjud parol so‘raladi |
| 6 | ABAC tekshiruvi va yozuv orasidagi poyga (TOCTOU) | Tekshiruvdan keyin oddiy `UPDATE ... WHERE id = ?` | `UPDATE ... WHERE id = ? AND assignee_id = ? AND status IN (...)` |

## Cheklovlar va yaxshilash yo‘llari

* Brute-force hisoblagichlari SQLite’da — bir nechta server nusxasida markaziy (Redis) saqlash kerak bo‘ladi.
* Pochta dev rejimda faylga yoziladi; production’da SMTP (`.env`) sozlanadi.
* `Secure` cookie atributi `COOKIE_SECURE=true` da qo‘yiladi; production’da HTTPS (reverse proxy) majburiy.
* JWT ishlatilmagan (B5 shartli): server tomonidagi sessiyalar darhol bekor qilinadi, shuning uchun refresh token rotatsiyasi kerak emas.
* Audit xesh-zanjiri bazani to‘liq qayta yozgan hujumchini to‘xtatmaydi — buning uchun oxirgi xeshni tashqi tizimga (WORM storage, SIEM) davriy yuborish kerak.
