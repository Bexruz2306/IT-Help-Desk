"""Demo ma'lumotlar: har bir rol uchun foydalanuvchi va bir nechta tiket.
Ishga tushirish: python -m app.seed
Parol .env dagi SEED_DEMO_PASSWORD dan olinadi; bo'lmasa tasodifiy yaratilib bir marta ko'rsatiladi."""
from __future__ import annotations

import os
import secrets
import time

from .config import build_config
from .db import Database
from .security.password import check_password_policy, hash_password

USERS = [
    ("admin@helpdesk.local", "Admin Adminov", ["admin"]),
    ("senior@helpdesk.local", "Sardor Katta-texnik", ["senior_technician"]),
    ("tech1@helpdesk.local", "Tohir Texnik", ["technician"]),
    ("tech2@helpdesk.local", "Timur Texnik", ["technician"]),
    ("user1@helpdesk.local", "Umid Foydalanuvchi", ["user"]),
    ("user2@helpdesk.local", "Ulug'bek Foydalanuvchi", ["user"]),
]


def seed_demo(db: Database, password: str, cost: int = 12, *, reset_existing_passwords: bool = False) -> dict[str, int]:
    h = hash_password(password, cost)
    n = int(time.time() * 1000)
    ids: dict[str, int] = {}
    with db.tx():
        for email, name, roles in USERS:
            ex = db.get("SELECT id FROM users WHERE email = ?", email)
            if ex:
                if reset_existing_passwords:
                    db.run(
                        "UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?",
                        h, n, ex["id"],
                    )
                    db.run("DELETE FROM sessions WHERE user_id = ?", ex["id"])
                ids[email] = ex["id"]
                continue
            uid = db.run(
                "INSERT INTO users(email, display_name, password_hash, email_verified, created_at, password_changed_at) VALUES (?, ?, ?, 1, ?, ?)",
                email, name, h, n, n,
            ).lastrowid
            for role in roles:
                db.run("INSERT INTO user_roles(user_id, role_id, granted_at) SELECT ?, id, ? FROM roles WHERE name = ?", uid, n, role)
            ids[email] = uid
        if not db.get("SELECT 1 AS x FROM tickets LIMIT 1"):
            def t(title, desc, cat, pr, by, to, status="open"):
                db.run(
                    "INSERT INTO tickets(title, description, category, priority, status, created_by, assignee_id, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", title, desc, cat, pr, status, ids[by], ids[to] if to else None, n, n,
                )
            t("Printer chop etmayapti", "3-qavatdagi HP printer qog'oz tiqilib qolgan deb ko'rsatmoqda.", "hardware", "medium", "user1@helpdesk.local", "tech1@helpdesk.local")
            t("VPN ulanmayapti", 'Uydan ishlaganda VPN "authentication failed" xatosini beradi.', "network", "high", "user1@helpdesk.local", "tech2@helpdesk.local", "in_progress")
            t("1C dasturiga kirish huquqi", "Buxgalteriya bo'limiga o'tdim, 1C ga kirish kerak.", "access", "low", "user2@helpdesk.local", None)
            t("Monitor miltillayapti", "Ikkinchi monitor har 5 daqiqada o'chib yonadi.", "hardware", "low", "user2@helpdesk.local", "tech1@helpdesk.local")
    return ids


def main() -> None:
    cfg = build_config()
    db = Database(cfg.db_file)
    password = os.getenv("SEED_DEMO_PASSWORD") or f"Hd-{secrets.token_urlsafe(9)}"
    errs = check_password_policy(password)
    if errs:
        raise SystemExit(f"SEED_DEMO_PASSWORD siyosatga mos emas: {'; '.join(errs)}")
    seed_demo(
        db,
        password,
        cfg.bcrypt_cost,
        reset_existing_passwords=os.getenv("SEED_DEMO_RESET_PASSWORDS") == "1",
    )
    print("Demo foydalanuvchilar: admin@, senior@, tech1@, tech2@, user1@, user2@ (helpdesk.local)")
    if not os.getenv("SEED_DEMO_PASSWORD"):
        print(f"Yaratilgan parol (faqat bir marta ko'rsatiladi): {password}")
    db.close()


if __name__ == "__main__":
    main()
