# Ma’lumotlar bazasi sxemasi (ER diagramma)

To‘liq SQL: [`backend/app/db/schema.sql`](../backend/app/db/schema.sql). Ma’lumotlar bazasi — SQLite (Python `sqlite3`). Barcha so‘rovlar parametrlangan (`?`), SQL injection’ga qarshi.

```mermaid
erDiagram
    users ||--o{ user_roles : "ega"
    roles ||--o{ user_roles : ""
    roles ||--o{ role_permissions : ""
    permissions ||--o{ role_permissions : ""
    users ||--o{ sessions : "faol sessiyalar"
    users ||--o{ backup_codes : "2FA zaxira"
    users ||--o{ auth_tokens : "reset/verify"
    users ||--o{ tickets : "created_by"
    users |o--o{ tickets : "assignee_id"
    tickets ||--o{ ticket_comments : ""
    users ||--o{ ticket_comments : "author_id"
    users |o--o{ ticket_comments : "impersonator_id"
    users |o--o{ audit_log : "user_id / impersonator_id"

    users {
        int id PK
        text email UK "COLLATE NOCASE"
        text display_name
        text password_hash "bcrypt cost 12; NULL = faqat Google"
        int email_verified
        text google_sub UK "id_token sub"
        text totp_secret_enc "AES-256-GCM"
        int totp_enabled
        int totp_last_step "replay himoyasi"
        int is_blocked
        int created_at
        int password_changed_at
    }
    roles {
        int id PK
        text name UK "user, technician, senior_technician, admin"
        text title
        text description
    }
    permissions {
        int id PK
        text name UK "resurs:amal[:doira]"
        text description
    }
    role_permissions {
        int role_id PK,FK
        int permission_id PK,FK
    }
    user_roles {
        int user_id PK,FK
        int role_id PK,FK
        int granted_by FK
        int granted_at
    }
    sessions {
        text id_hash PK "SHA-256(sessiya ID)"
        text ref UK "ommaviy identifikator"
        int user_id FK
        text data "JSON: csrf, pending2fa, oauth, impersonation"
        int created_at
        int last_seen "idle timeout"
        int absolute_expires "absolyut muddat"
        text ip
        text user_agent
    }
    backup_codes {
        int id PK
        int user_id FK
        text code_hash "HMAC-SHA256"
        int used_at
    }
    auth_tokens {
        int id PK
        int user_id FK
        text purpose "reset | verify"
        text token_hash UK "SHA-256(token)"
        int expires_at
        int used_at
    }
    login_throttle {
        text key PK "email:... | ip:... | reset:..."
        int failures
        int first_failure
        int locked_until
    }
    tickets {
        int id PK
        text title
        text description
        text category
        text priority
        text status "open, in_progress, closed, cancelled"
        int created_by FK
        int assignee_id FK "ABAC atributi"
        text resolution
        int closed_by FK
    }
    ticket_comments {
        int id PK
        int ticket_id FK
        int author_id FK
        int impersonator_id FK
        text body
    }
    audit_log {
        int id PK
        int ts
        text event
        text result "success, failure, denied, info"
        int user_id
        int impersonator_id
        text target_type
        text target_id
        text ip
        text user_agent
        text details "JSON, maxfiy maydonlarsiz"
        text prev_hash
        text hash "SHA-256(prev_hash + yozuv)"
    }
```

## Maxfiy ma’lumotlar qanday saqlanadi

| Ma’lumot | Saqlanishi | Nima uchun |
|---|---|---|
| Parol | `bcrypt`, cost = 12, har bir xeshda tasodifiy 128-bit salt | Sekin xesh — brute-force qimmat; salt — rainbow table’ga qarshi |
| Sessiya ID | Cookie’da asl qiymat, bazada `SHA-256` | Baza sizib chiqsa ham sessiyani o‘g‘irlab bo‘lmaydi |
| Reset/verify tokeni | Bazada `SHA-256` | Xuddi shunday |
| TOTP siri | `AES-256-GCM` (kalit `.env` dagi `APP_SECRET` dan) | Sirning o‘zi kerak (HMAC hisoblash uchun), shuning uchun xesh emas, shifrlash |
| Zaxira kodlar | `HMAC-SHA256(APP_SECRET, kod)` | Bir martalik, faqat solishtirish kerak |
| Google `client_secret` | Faqat `.env` | Kodda va repozitoriyda yo‘q (D2) |

## Audit jurnalining himoyasi

* `audit_no_update` va `audit_no_delete` triggerlari — ilova orqali yozuvni o‘zgartirish/o‘chirish mumkin emas;
* har bir yozuv oldingisining xeshini saqlaydi (hash chain) — kimdir bazani qo‘lda tahrirlasa ham, `verifyChain()` buzilgan yozuvni ko‘rsatadi (admin paneli → Audit jurnali sahifasining yuqorisida).
