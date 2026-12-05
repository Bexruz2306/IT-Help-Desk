-- IT Help Desk — ma'lumotlar bazasi sxemasi (SQLite)
PRAGMA foreign_keys = ON;

-- ============ Subyektlar ============
CREATE TABLE IF NOT EXISTS users (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  email           TEXT    NOT NULL UNIQUE COLLATE NOCASE,
  display_name    TEXT    NOT NULL,
  password_hash   TEXT,                       -- bcrypt ($2b$12$...); NULL = faqat Google akkaunt
  email_verified  INTEGER NOT NULL DEFAULT 0,
  google_sub      TEXT    UNIQUE,             -- Google id_token "sub" (o'zgarmas identifikator)
  totp_secret_enc TEXT,                       -- AES-256-GCM bilan shifrlangan TOTP siri
  totp_enabled    INTEGER NOT NULL DEFAULT 0,
  totp_last_step  INTEGER,                    -- TOTP kodni qayta ishlatishga (replay) qarshi
  is_blocked      INTEGER NOT NULL DEFAULT 0,
  created_at      INTEGER NOT NULL,
  password_changed_at INTEGER
);

-- ============ RBAC ============
CREATE TABLE IF NOT EXISTS roles (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL UNIQUE,           -- user, technician, senior_technician, admin
  title       TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS permissions (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL UNIQUE,           -- resurs:amal[:doira], masalan ticket:close
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id       INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_roles (
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id    INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  granted_by INTEGER REFERENCES users(id),
  granted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, role_id)
);

-- ============ Sessiyalar (server tomonida) ============
CREATE TABLE IF NOT EXISTS sessions (
  id_hash          TEXT PRIMARY KEY,          -- SHA-256(sessiya ID). Asl ID faqat cookie'da
  ref              TEXT NOT NULL UNIQUE,      -- UI/admin uchun ommaviy identifikator
  user_id          INTEGER REFERENCES users(id) ON DELETE CASCADE,
  data             TEXT NOT NULL DEFAULT '{}',
  created_at       INTEGER NOT NULL,
  last_seen        INTEGER NOT NULL,
  absolute_expires INTEGER NOT NULL,
  ip               TEXT,
  user_agent       TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- ============ Autentifikatsiya yordamchi jadvallari ============
CREATE TABLE IF NOT EXISTS backup_codes (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,                    -- HMAC-SHA256(APP_SECRET, kod)
  used_at   INTEGER
);

CREATE TABLE IF NOT EXISTS auth_tokens (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose    TEXT NOT NULL CHECK (purpose IN ('reset', 'verify')),
  token_hash TEXT NOT NULL UNIQUE,            -- SHA-256(token); tokenning o'zi saqlanmaydi
  expires_at INTEGER NOT NULL,
  used_at    INTEGER,
  created_at INTEGER NOT NULL
);

-- Brute-force himoyasi: kalit = "email:<email>" yoki "ip:<ip>" (A8)
CREATE TABLE IF NOT EXISTS login_throttle (
  key           TEXT PRIMARY KEY,
  failures      INTEGER NOT NULL DEFAULT 0,
  first_failure INTEGER NOT NULL,
  locked_until  INTEGER
);

-- ============ Variant resurslari: tiketlar ============
CREATE TABLE IF NOT EXISTS tickets (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  title       TEXT NOT NULL,
  description TEXT NOT NULL,
  category    TEXT NOT NULL CHECK (category IN ('hardware', 'software', 'network', 'access', 'other')),
  priority    TEXT NOT NULL CHECK (priority IN ('low', 'medium', 'high', 'critical')),
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'closed', 'cancelled')),
  created_by  INTEGER NOT NULL REFERENCES users(id),
  assignee_id INTEGER REFERENCES users(id),
  resolution  TEXT,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  closed_at   INTEGER,
  closed_by   INTEGER REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_tickets_creator ON tickets(created_by);
CREATE INDEX IF NOT EXISTS idx_tickets_assignee ON tickets(assignee_id);

CREATE TABLE IF NOT EXISTS ticket_comments (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket_id       INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  author_id       INTEGER NOT NULL REFERENCES users(id),
  impersonator_id INTEGER REFERENCES users(id),  -- admin foydalanuvchi nomidan yozgan bo'lsa
  body            TEXT NOT NULL,
  created_at      INTEGER NOT NULL
);

-- ============ Audit jurnali (D1) ============
-- Har bir yozuv oldingisining xeshini saqlaydi (hash chain) — o'zgartirish aniqlanadi.
CREATE TABLE IF NOT EXISTS audit_log (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  ts              INTEGER NOT NULL,
  event           TEXT NOT NULL,
  result          TEXT NOT NULL CHECK (result IN ('success', 'failure', 'denied', 'info')),
  user_id         INTEGER,                    -- amal kimning nomidan bajarildi (samarali foydalanuvchi)
  impersonator_id INTEGER,                    -- impersonation paytida haqiqiy admin ID
  target_type     TEXT,
  target_id       TEXT,
  ip              TEXT,
  user_agent      TEXT,
  details         TEXT,                       -- JSON, maxfiy maydonlar olib tashlangan
  prev_hash       TEXT NOT NULL,
  hash            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log(event);

-- Audit jurnalini ilova orqali o'zgartirish/o'chirishni taqiqlash
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log faqat qo''shish uchun'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log faqat qo''shish uchun'); END;
