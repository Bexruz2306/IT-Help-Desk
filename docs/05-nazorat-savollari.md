# Himoya uchun nazorat savollari — qisqa javoblar (shu loyiha misolida)

## Autentifikatsiya

**1. Identifikatsiya, autentifikatsiya va avtorizatsiyaning farqi?**
Identifikatsiya — “men kimman” deb da’vo qilish (email kiritish). Autentifikatsiya — da’voni isbotlash (parol + TOTP yoki Google id_token) — `POST /api/auth/login`, `POST /api/auth/login/2fa`. Avtorizatsiya — isbotlangan foydalanuvchiga nima ruxsat etilganini aniqlash — `require_permission()` (RBAC) va `can_close_ticket()` (ABAC).

**2. Nega parol shifrlanmaydi, xeshlanadi? Salt va cost nima uchun?**
Shifrlangan parolni kalit bilan ochish mumkin — kalit sizib chiqsa, barcha parollar ochiladi. Xesh bir tomonlama: tizim parolni bilishi shart emas, faqat solishtiradi. Salt (bcrypt’da 128 bit, har xeshda har xil) bir xil parollarning xeshlari bir xil bo‘lishiga va rainbow table’larga qarshi. Cost=12 (2¹² iteratsiya) — bitta tekshiruv ~250 ms, ya’ni brute-force juda qimmatlashadi. Kod: `backend/app/security/password.py`.

**3. Argon2id bcrypt’dan qaysi jihati bilan ustun?**
Argon2id memory-hard: har bir urinish ko‘p xotira talab qiladi, shuning uchun GPU/ASIC bilan parallel buzish qimmat. bcrypt faqat 4 KB xotira ishlatadi va 72 baytdan uzun parolni kesadi (shuning uchun bizda parol ≤ 72 bayt cheklovi bor).

**4. OAuth 2.0 va OpenID Connect farqi? access_token va id_token?**
OAuth 2.0 — avtorizatsiya (resursga kirish huquqini berish) protokoli. OIDC — uning ustidagi autentifikatsiya qatlami. `access_token` — Google API’ga murojaat uchun (biz ishlatmaymiz). `id_token` — foydalanuvchi kimligi haqidagi imzolangan JWT; biz aynan uni tekshirib, `sub` bo‘yicha foydalanuvchini aniqlaymiz.

**5. PKCE qanday hujumdan himoya qiladi?**
Authorization code’ni ushlab qolish (interception) hujumidan: `code` o‘g‘irlansa ham, `code_verifier` faqat bizning sessiyamizda — usiz token endpointi `code`ni almashtirmaydi. `createPkcePair()` → `code_challenge = BASE64URL(SHA256(verifier))`.

**6. state va nonce vazifasi, qachon tekshiriladi?**
`state` — callback so‘rovi aynan shu brauzerda boshlangan kirishga tegishli ekanini tasdiqlaydi (login CSRF’ga qarshi); callback’ning eng boshida, token almashtirishdan oldin tekshiriladi. `nonce` — id_token aynan shu so‘rov uchun berilganini tasdiqlaydi (token replay’ga qarshi); id_token tekshiruvida solishtiriladi. Ikkalasi ham bir martalik — sessiyadan darhol o‘chiriladi.

**7. id_token’ning qaysi maydonlarini tekshirish shart?**
Imzo (JWKS, `alg=RS256` qat’iy), `iss` (Google), `aud`/`azp` (bizning client_id), `exp`/`iat` (muddat), `nonce`, `email_verified`. Kod: `verify_id_token()`; testlar: `T9`, `test_unit.py::test_id_token_*` (A5).

**8. Faqat email bo‘yicha akkauntlarni bog‘lash xavfi?**
Pre-account takeover: hujumchi qurbon emaili bilan oldindan ro‘yxatdan o‘tadi; qurbon keyin Google bilan kirsa va tizim avtomatik bog‘lasa — hujumchining paroli ham qurbon akkauntiga kirishda davom etadi. Shuningdek, `email_verified=false` bo‘lgan IdP emailiga ishonib bo‘lmaydi. Bizda: `email_verified` majburiy; tasdiqlangan mahalliy akkaunt uchun parol so‘raladi; tasdiqlanmagan bo‘lsa — uning paroli o‘chiriladi.

**9. TOTP qanday ishlaydi? Nega SMS kuchsizroq?**
`kod = HOTP(secret, floor(vaqt/30))`, HOTP = HMAC-SHA1 + dynamic truncation → 6 raqam. Sir faqat telefonda va serverda. SMS — SIM-swap, SS7 hujumlari, operator orqali ushlab qolish mumkin. Kod: `backend/app/security/totp.py`; RFC 6238 vektorlari bilan test qilingan.

**10. Session fixation va uni bartaraf etish?**
Hujumchi qurbonga o‘zi bilgan sessiya ID’ni qo‘ydiradi va qurbon kirgandan keyin shu ID bilan kiradi. Bizda muvaffaqiyatli kirishda `session.regenerate()` — eski yozuv o‘chiriladi, yangi ID beriladi (`backend/app/auth_service.py` → `finish_login`). Test: `T6`.

**11. HttpOnly, Secure, SameSite qaysi hujumlarga qarshi?**
HttpOnly — XSS orqali `document.cookie` dan o‘g‘irlashga qarshi. Secure — HTTP orqali ochiq tarmoqda ushlab qolishga qarshi. SameSite=Lax — boshqa saytdan POST so‘rovlarida cookie yuborilmaydi (CSRF). Strict emas, Lax — chunki Google’dan qaytish (cross-site GET) paytida cookie kerak.

**12. Sessiya va JWT: afzallik/kamchilik? JWT’ni qanday bekor qilish mumkin?**
Server sessiyasi darhol bekor qilinadi (logout, bloklash), lekin server holat saqlaydi. JWT — holatsiz, masshtablash oson, lekin muddati tugaguncha bekor qilib bo‘lmaydi: qisqa muddat + refresh token rotatsiyasi + denylist (jti) kerak. Biz sessiyani tanladik: “barcha qurilmalardan chiqish” va bloklash darhol ishlaydi.

## Avtorizatsiya

**13. DAC, MAC, RBAC, ABAC — qaysi biri mos?**
DAC — egasi ruxsat beradi; MAC — markaziy daraja/belgilar; RBAC — rollar orqali; ABAC — atributlar bo‘yicha qoidalar. Help Desk uchun RBAC (4 ta aniq rol) + ABAC (`assignee_id`, `created_by`, `status` atributlari) gibridi mos: rollar umumiy huquqlarni, atributlar esa aniq obyektga ruxsatni belgilaydi.

**14. “Deny by default” kodda qanday?**
`SecurityMiddleware` (`backend/app/main.py`) — ommaviy ro‘yxatda bo‘lmagan har qanday yo‘l uchun 401; har bir marshrutda `Depends(require_permission(...))`; ruxsatlar ro‘yxatida yo‘q amal — rad. `backend/tests/test_routes.py` himoyasiz marshrut qo‘shilsa yiqiladi. Siyosat funksiyalari ham `allow` ni faqat aniq shart bajarilganda qaytaradi.

**15. IDOR va nega uni frontendda bartaraf etib bo‘lmaydi?**
Obyekt identifikatorini (`/tickets/1`) o‘zgartirib, boshqa birovning yozuviga kirish. Hujumchi brauzerni chetlab, to‘g‘ridan-to‘g‘ri HTTP so‘rov yuboradi — tugmani yashirish hech narsani to‘xtatmaydi. Bizda har bir so‘rovda `loadTicket(req, res, policy)` serverda tekshiradi.

**16. Vertikal va gorizontal huquq oshirish?**
Vertikal — yuqoriroq rol huquqini olish (user → admin panel, T2). Gorizontal — bir xil roldagi boshqa foydalanuvchi resursiga kirish (user2 → user1 tiketi, T3).

**17. Least privilege va SoD tizimda?**
Yangi foydalanuvchi faqat `user`; admin tiketlarni yopa/biriktira olmaydi; texnik tiket biriktira olmaydi; admin o‘z rolini o‘zgartira olmaydi; impersonation’da admin huquqlari o‘chadi; tiketni yopish faqat biriktirilgan texnikka.

**18. Ierarxik RBAC’da meros va xavfi?**
Yuqori rol quyi rol huquqlarini meros oladi (katta texnik ⊇ texnik). Xavf: meros orqali kutilmagan huquq to‘planishi (privilege creep) va SoD buzilishi. Biz merosni ochiq ro‘yxat bilan (`BASE` + qo‘shimchalar) yozdik, admin esa texnik huquqlarini meros olmaydi.

**19. ACL ruxsat beradi, rol taqiqlaydi — qaysi ustun?**
Xavfsiz tamoyil: aniq taqiq (deny) ustun. Bizda ABAC sharti bajarilmasa, rol ruxsati bo‘lsa ham rad etiladi (katta texnik ham o‘ziga biriktirilmagan tiketni yopolmaydi).

**20. Audit jurnalida nima yozilishi/yozilmasligi kerak? Uni qanday himoya qilish mumkin?**
Yoziladi: vaqt, foydalanuvchi, impersonator, IP, hodisa, natija, obyekt. Yozilmaydi: parol, token, TOTP kodi, cookie, client_secret — `redact()` kalit nomi bo‘yicha olib tashlaydi. Himoya: `UPDATE/DELETE` triggerlar bilan taqiqlangan; xesh-zanjir o‘zgartirishni aniqlaydi; amalda tashqi WORM/SIEM ga ham yuboriladi.
