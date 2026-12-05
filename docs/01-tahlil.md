# 1-bosqich. Tahlil va loyihalash

**Variant:** 16 — IT Help Desk (tiketlar)
**Rollar:** Foydalanuvchi, texnik, katta texnik, admin
**Majburiy ABAC qoidasi:** Texnik faqat o‘ziga biriktirilgan tiketni yopadi
**O‘ziga xos vazifa:** Admin foydalanuvchi nomidan kirishi (impersonation): banner ko‘rsatiladi va auditda ikkala ID yoziladi

## 1.1. Subyektlar (kim?)

| Subyekt | Tizimdagi nomi | Tavsif |
|---|---|---|
| Anonim mehmon | — | Faqat kirish, ro‘yxatdan o‘tish, parolni tiklash sahifalari |
| Foydalanuvchi | `user` | Xodim: muammo haqida tiket ochadi, o‘z tiketlarini kuzatadi |
| Texnik | `technician` | Unga biriktirilgan tiketlar ustida ishlaydi va ularni yopadi |
| Katta texnik | `senior_technician` | Barcha tiketlarni ko‘radi, texniklarga taqsimlaydi |
| Administrator | `admin` | Foydalanuvchilar, rollar, sessiyalar, audit; impersonation |

Har bir ro‘yxatdan o‘tgan (parol yoki Google orqali) foydalanuvchi avtomatik ravishda faqat `user` roliga ega bo‘ladi (eng kam imtiyoz). Boshqa rollarni faqat administrator beradi.

## 1.2. Obyektlar (resurslar)

| Resurs | Jadval | Atributlar (ABAC uchun) |
|---|---|---|
| Tiket | `tickets` | `created_by`, `assignee_id`, `status`, `priority`, `category` |
| Izoh | `ticket_comments` | `ticket_id`, `author_id`, `impersonator_id` |
| Foydalanuvchi akkaunti | `users` | `is_blocked`, `email_verified`, `totp_enabled` |
| Rol tayinlovi | `user_roles` | `granted_by` |
| Sessiya | `sessions` | `user_id`, `last_seen`, `absolute_expires` |
| Audit jurnali | `audit_log` | `user_id`, `impersonator_id`, `result` |

## 1.3. Ruxsatlar (permissions)

Ruxsatlar `resurs:amal[:doira]` ko‘rinishida nomlanadi va `backend/app/db/rbac_seed.py` faylida yagona manba sifatida saqlanadi; ilova ishga tushganda bazaga (`roles`, `permissions`, `role_permissions`) sinxronlanadi.

| Ruxsat | Ma’nosi |
|---|---|
| `ticket:create` | Yangi tiket ochish |
| `ticket:read:own` | O‘zi ochgan tiketlarni ko‘rish |
| `ticket:read:assigned` | O‘ziga biriktirilgan tiketlarni ko‘rish |
| `ticket:read:all` | Barcha tiketlarni ko‘rish |
| `ticket:update:own` | O‘z tiketini (ochiq holatda) tahrirlash |
| `ticket:cancel:own` | O‘z tiketini bekor qilish |
| `ticket:comment` | Ko‘rish huquqi bor tiketga izoh yozish |
| `ticket:progress` | Tiketni “jarayonda” holatiga o‘tkazish |
| `ticket:close` | Tiketni yopish (ABAC sharti bilan) |
| `ticket:assign` | Tiketni texnikka biriktirish |
| `account:manage` | O‘z profili, paroli, 2FA, sessiyalari |
| `admin:users:read` | Foydalanuvchilar ro‘yxati |
| `admin:roles:manage` | Rollarni berish/olish |
| `admin:users:block` | Bloklash/blokdan chiqarish |
| `admin:sessions:manage` | Faol sessiyalarni ko‘rish va bekor qilish |
| `admin:audit:read` | Audit jurnalini ko‘rish |
| `admin:impersonate` | Foydalanuvchi nomidan kirish |

## 1.4. Ruxsatlar matritsasi: rol × ruxsat (C1)

✓ — ruxsat bor; ✓ᴬ — ruxsat bor, lekin qo‘shimcha ABAC/obyekt sharti bilan; — — ruxsat yo‘q (deny by default).

| Ruxsat | Foydalanuvchi | Texnik | Katta texnik | Admin |
|---|:-:|:-:|:-:|:-:|
| `ticket:create` | ✓ | ✓ | ✓ | — |
| `ticket:read:own` | ✓ᴬ | ✓ᴬ | ✓ᴬ | — |
| `ticket:read:assigned` | — | ✓ᴬ | ✓ᴬ | — |
| `ticket:read:all` | — | — | ✓ | ✓ |
| `ticket:update:own` | ✓ᴬ | ✓ᴬ | ✓ᴬ | — |
| `ticket:cancel:own` | ✓ᴬ | ✓ᴬ | ✓ᴬ | — |
| `ticket:comment` | ✓ᴬ | ✓ᴬ | ✓ᴬ | — |
| `ticket:progress` | — | ✓ᴬ | ✓ᴬ | — |
| `ticket:close` | — | ✓ᴬ | ✓ᴬ | — |
| `ticket:assign` | — | — | ✓ | — |
| `account:manage` | ✓ | ✓ | ✓ | ✓ |
| `admin:users:read` | — | — | — | ✓ |
| `admin:roles:manage` | — | — | — | ✓ᴬ |
| `admin:users:block` | — | — | — | ✓ᴬ |
| `admin:sessions:manage` | — | — | — | ✓ |
| `admin:audit:read` | — | — | — | ✓ |
| `admin:impersonate` | — | — | — | ✓ᴬ |

**Eng kam imtiyoz va vazifalarni ajratish (SoD):** administrator tiketlar ustida ishlamaydi (yaratish, yopish, biriktirish yo‘q) — u faqat kuzatadi (`ticket:read:all`) va kirish nazoratini boshqaradi. Katta texnik esa foydalanuvchilar va rollarni boshqara olmaydi.

## 1.5. Ruxsatlar matritsasi: rol × resurs × amal

C — create, R — read, U — update, D — delete/cancel, X — maxsus amal.

| Resurs \ Rol | Foydalanuvchi | Texnik | Katta texnik | Admin |
|---|---|---|---|---|
| **Tiket** | C; R (o‘ziniki); U, D (o‘ziniki, `open`) | C; R (o‘ziniki + biriktirilgan); U, D (o‘ziniki); X: start, **close (faqat biriktirilgan)** | C; R (barchasi); U, D (o‘ziniki); X: **assign**, start/close (faqat biriktirilgan) | R (barchasi) |
| **Izoh** | C, R (ko‘ra oladigan va faol tiketda) | C, R (shunday) | C, R (shunday) | R |
| **Foydalanuvchi** | R, U (faqat o‘z profili: `display_name`) | shunday | shunday | R (barchasi); X: block/unblock (o‘zidan tashqari) |
| **Rol tayinlovi** | — | — | — | C, D (o‘ziga emas; oxirgi admin olinmaydi) |
| **Sessiya** | R, D (faqat o‘ziniki) | shunday | shunday | R, D (barchasi) |
| **Audit jurnali** | R (faqat o‘ziga oid yozuvlar) | shunday | shunday | R (barchasi); hech kim U/D qila olmaydi |
| **Impersonation** | — | — | — | X: start (admin bo‘lmagan, bloklanmagan foydalanuvchiga; parol/TOTP qayta so‘raladi) |

## 1.6. ABAC qoidasining formal yozuvi (C4)

Belgilar: `s` — subyekt (so‘rov yuborgan samarali foydalanuvchi), `t` — tiket.

```
close(s, t) = has_perm(s, "ticket:close")
            ∧ t.assignee_id ≠ NULL
            ∧ t.assignee_id = s.id
            ∧ t.status ∈ {open, in_progress}
```

Ya’ni: **texnik (yoki katta texnik) faqat o‘ziga biriktirilgan va hali yopilmagan tiketni yopadi.** Katta texnik ham bu qoidadan istisno emas — u tiketni avval o‘ziga biriktirishi kerak (bu harakat auditga yoziladi).

Amalga oshirilishi: `backend/app/authz/policies.py` → `can_close_ticket()`; marshrut: `POST /api/tickets/{id}/close` (`backend/app/routers/tickets.py`). Tekshiruv va yozuv o‘rtasidagi poyga holatiga (TOCTOU) qarshi SQL’ning o‘zida ham shart bor:

```sql
UPDATE tickets SET status = 'closed', ...
WHERE id = ? AND assignee_id = ? AND status IN ('open','in_progress')
```

Boshqa obyekt darajasidagi (IDOR) qoidalar:

```
view(s, t)    = has_perm(s,"ticket:read:all")
              ∨ (has_perm(s,"ticket:read:own")      ∧ t.created_by  = s.id)
              ∨ (has_perm(s,"ticket:read:assigned") ∧ t.assignee_id = s.id)
edit(s, t)    = has_perm(s,"ticket:update:own") ∧ t.created_by = s.id ∧ t.status = open
start(s, t)   = has_perm(s,"ticket:progress")   ∧ t.assignee_id = s.id ∧ t.status = open
comment(s, t) = has_perm(s,"ticket:comment")    ∧ view(s,t) ∧ t.status ∈ {open, in_progress}
assign(s, t, u) = has_perm(s,"ticket:assign") ∧ t.status ∈ {open, in_progress}
                ∧ ("technician" ∈ roles(u) ∨ "senior_technician" ∈ roles(u)) ∧ ¬u.is_blocked
```

## 1.7. Impersonation qoidalari (o‘ziga xos vazifa)

```
impersonate(a, u) = has_perm(a, "admin:impersonate")
                  ∧ a.id ≠ u.id
                  ∧ "admin" ∉ roles(u)          -- boshqa admin nomidan kirish taqiqlangan
                  ∧ ¬u.is_blocked
                  ∧ reauth(a)                   -- admin parol yoki TOTP ni qayta kiritadi
                  ∧ len(reason) ≥ 5
```

Impersonation davomida:

* **samarali foydalanuvchi** = `u` — ruxsatlar faqat `u` niki, admin huquqlari ishlamaydi;
* sahifa yuqorisida sariq **banner** ko‘rsatiladi (`frontend/src/Layout.jsx` → `ImpersonationBanner`);
* har bir audit yozuvida `user_id = u.id` va `impersonator_id = a.id` — **ikkala ID**;
* izohlar ham `impersonator_id` bilan saqlanadi va UI’da “admin X tomonidan” deb ko‘rsatiladi;
* parol, 2FA, Google bog‘lash va sessiyalarni o‘zgartirish taqiqlangan;
* maksimal davomiylik 30 daqiqa, keyin avtomatik tugaydi (`impersonation.end`, `reason: timeout`);
* foydalanuvchi o‘z “Mening faoliyatim” sahifasida admin nomidan bajarilgan amallarni ko‘radi.
