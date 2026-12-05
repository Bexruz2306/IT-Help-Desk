# Autentifikatsiya oqimlari sxemalari

Sxemalar [Mermaid](https://mermaid.js.org) formatida — GitHub ularni avtomatik rasm sifatida ko‘rsatadi.

## 1. Ro‘yxatdan o‘tish (A1–A3)

```mermaid
sequenceDiagram
    actor B as Brauzer
    participant S as Server
    participant DB as SQLite
    participant M as Pochta
    B->>S: GET /register
    S-->>B: forma + CSRF token
    B->>S: POST /api/auth/register (email, ism, parol) + X-CSRF-Token
    S->>S: CSRF tekshiruvi
    S->>S: Parol siyosati: >=10 belgi, keng tarqalgan parollar, email/ism yo'q
    alt email allaqachon bor
        S->>M: egasiga "ro'yxatdan o'tishga urinish" xati
    else yangi email
        S->>S: bcrypt(parol, cost=12) — tasodifiy salt bilan
        S->>DB: INSERT users (email_verified=0) + user_roles(user)
        S->>DB: auth_tokens(verify, SHA-256(token), 24 soat)
        S->>M: /verify-email?token=...
    end
    S-->>B: bir xil javob: "tasdiqlash havolasi yuborildi"
    B->>S: GET /verify-email?token=...
    S->>DB: token xeshi bo'yicha, ishlatilmagan, muddati o'tmagan -> used_at
    S->>DB: email_verified = 1
```

## 2. Parol bilan kirish (A1, A8, B2)

```mermaid
sequenceDiagram
    actor B as Brauzer
    participant S as Server
    participant DB as SQLite
    B->>S: GET /login
    S-->>B: Set-Cookie hd_sid=A (anonim sessiya, HttpOnly, SameSite=Lax) + CSRF token
    B->>S: POST /api/auth/login (email, parol, next) + X-CSRF-Token
    S->>DB: login_throttle: email:<email> va ip:<ip> bloklanganmi?
    alt bloklangan
        S-->>B: 429 "15 daqiqadan so'ng"
    end
    S->>DB: SELECT user BY email
    S->>S: bcrypt.compare (foydalanuvchi bo'lmasa ham soxta xesh bilan)
    alt noto'g'ri
        S->>DB: failures++ (5 ta -> locked_until = now + 15 min)
        S->>DB: audit auth.login failure (+ auth.lockout)
        S-->>B: 401 "Email yoki parol noto'g'ri"
    else to'g'ri va 2FA yoqilgan
        S->>DB: DELETE session A, INSERT session B (userId yo'q, pending2fa)
        S-->>B: 303 /login/2fa, Set-Cookie hd_sid=B
    else to'g'ri, 2FA yo'q
        S->>DB: DELETE session A, INSERT session C (user_id)
        S->>DB: audit auth.login success
        S-->>B: 303 safeNext(next), Set-Cookie hd_sid=C
    end
```

## 3. Google orqali kirish — OAuth 2.0 Authorization Code + PKCE (A4–A7)

```mermaid
sequenceDiagram
    actor B as Brauzer
    participant S as Ilova serveri
    participant G as Google (accounts.google.com)
    participant T as Google token endpoint
    participant J as Google JWKS
    B->>S: 1. GET /auth/google
    S->>S: 2. state, nonce, code_verifier = random(32 bayt)<br/>code_challenge = BASE64URL(SHA256(code_verifier))
    S->>S: sessiyaga {state, nonce, code_verifier, createdAt}
    S-->>B: 303 -> G /o/oauth2/v2/auth?response_type=code&scope=openid email profile<br/>&state&nonce&code_challenge&code_challenge_method=S256
    B->>G: 3. Login + rozilik
    G-->>B: 4. 302 -> /auth/google/callback?code&state
    B->>S: GET /auth/google/callback?code&state (cookie SameSite=Lax yuboriladi)
    S->>S: 5. state === sessiyadagi state? (yo'q bo'lsa 400 — CSRF)<br/>oqim bir martalik: sessiyadan o'chiriladi
    S->>T: 6. POST code + code_verifier + client_id + client_secret + redirect_uri
    T-->>S: 7. id_token + access_token
    S->>J: kid bo'yicha ochiq kalit (kesh)
    S->>S: 8. id_token tekshiruvi:<br/>alg = RS256, imzo (JWKS), iss, aud, azp, exp, iat, nonce, email_verified
    alt google_sub bo'yicha foydalanuvchi bor
        S->>S: kirish (2FA yoqilgan bo'lsa -> /login/2fa)
    else email bo'yicha tasdiqlangan mahalliy akkaunt bor
        S-->>B: /auth/google/link — mavjud akkaunt paroli (+TOTP) so'raladi (A7)
    else email bo'yicha TASDIQLANMAGAN mahalliy akkaunt bor
        S->>S: tasdiqlanmagan parol/2FA/sessiyalar o'chiriladi, google_sub bog'lanadi
    else yangi
        S->>S: yangi foydalanuvchi (role=user, email_verified=1)
    end
    S->>S: 9. sessiya ID yangilanadi (regenerate), HttpOnly cookie
    S-->>B: 303 /dashboard
    Note over B,S: 10. Har bir keyingi so'rovda: sessiya -> foydalanuvchi -> RBAC -> ABAC
```

**5-qadam** (`backend/app/routers/google.py`, `safe_equal(state, flow["state"])`) bajarilmasa — hujumchi o‘z `code`ini qurbon brauzeriga “yopishtirib”, qurbonni hujumchi akkauntiga kiritishi mumkin (login CSRF).
**8-qadam** (`backend/app/security/google_oidc.py`, `verify_id_token`) bajarilmasa — soxta yoki boshqa ilova uchun berilgan token bilan istalgan email nomidan kirish mumkin bo‘lardi.

## 4. Ikki faktorli autentifikatsiya — TOTP (A9)

```mermaid
sequenceDiagram
    actor B as Brauzer
    participant S as Server
    participant A as Google Authenticator
    Note over B,S: Yoqish
    B->>S: GET /account/2fa/setup
    S->>S: secret = random(20 bayt) -> base32, sessiyada vaqtincha
    S-->>B: QR (otpauth://totp/IT Help Desk:email?secret&issuer&period=30&digits=6)
    B->>A: QR skanerlash
    B->>S: POST /account/2fa/enable (code)
    S->>S: HOTP(secret, floor(t/30)) ±1 qadam
    S->>S: secret -> AES-256-GCM(APP_SECRET) -> users.totp_secret_enc
    S->>S: 10 ta zaxira kod -> HMAC-SHA256 -> backup_codes
    S-->>B: zaxira kodlar (faqat bir marta)
    Note over B,S: Kirish
    B->>S: POST /login (parol to'g'ri)
    S-->>B: 303 /login/2fa (sessiyada pending2fa, foydalanuvchi hali kirmagan)
    B->>S: POST /login/2fa (6 raqam yoki zaxira kod)
    S->>S: TOTP tekshiruvi + totp_last_step (replay'ga qarshi)<br/>5 xato -> akkaunt 15 daqiqa bloklanadi
    S-->>B: 303 /dashboard, yangi sessiya ID
```

## 5. Parolni tiklash (A10)

```mermaid
sequenceDiagram
    actor B as Brauzer
    participant S as Server
    participant DB as SQLite
    participant M as Pochta
    B->>S: POST /forgot-password (email)
    alt foydalanuvchi bor va limit oshmagan (15 daqiqada 3 ta)
        S->>DB: eski tokenlar bekor, INSERT auth_tokens(reset, SHA-256(token), now+15 min)
        S->>M: /reset-password?token=... (256 bit)
    end
    S-->>B: HAR DOIM bir xil javob (email mavjudligi oshkor qilinmaydi)
    B->>S: GET /reset-password?token (Referrer-Policy: no-referrer)
    B->>S: POST /reset-password (token, yangi parol)
    S->>DB: token: xesh mos, used_at IS NULL, expires_at > now -> used_at = now (atomar)
    S->>DB: bcrypt(yangi parol), DELETE FROM sessions WHERE user_id (barcha qurilmalardan chiqish)
    S-->>B: 303 /login?reset=1
```

## 6. Impersonation (16-variant)

```mermaid
sequenceDiagram
    actor A as Admin brauzeri
    participant S as Server
    participant DB as audit_log
    A->>S: POST /api/admin/users/5/impersonate (sabab, parol yoki TOTP) + X-CSRF-Token
    S->>S: admin:impersonate? o'zi emas? maqsad admin emas? bloklanmagan? qayta tasdiqlash OK?
    S->>S: session.regenerate(admin.id, {impersonation: {targetId: 5, startedAt, reason}})
    S->>DB: impersonation.start (user_id=5, impersonator_id=admin)
    A->>S: GET /tickets/2
    S->>S: req.user = 5-foydalanuvchi (uning ruxsatlari), req.impersonator = admin
    S-->>A: sahifa + sariq banner
    A->>S: POST /tickets/2/comments
    S->>DB: ticket.commented (user_id=5, impersonator_id=admin)
    A->>S: POST /impersonation/stop (yoki 30 daqiqa o'tdi)
    S->>DB: impersonation.end (user_id=5, impersonator_id=admin)
```
