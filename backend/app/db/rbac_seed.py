"""Ruxsatlar matritsasi (C1) — yagona manba. docs/01-tahlil.md dagi jadval shu yerdan olingan.
Format: resurs:amal[:doira]. Ro'yxatda yo'q har qanday ruxsat — rad etiladi (deny by default)."""

ROLES = [
    {"name": "user", "title": "Foydalanuvchi", "description": "Tiket ochadi, o'z tiketlarini kuzatadi"},
    {"name": "technician", "title": "Texnik", "description": "O'ziga biriktirilgan tiketlar ustida ishlaydi va ularni yopadi"},
    {"name": "senior_technician", "title": "Katta texnik", "description": "Barcha tiketlarni ko'radi va texniklarga taqsimlaydi"},
    {"name": "admin", "title": "Administrator", "description": "Foydalanuvchilar, rollar, sessiyalar, audit; impersonation"},
]

PERMISSIONS = {
    "ticket:create": "Yangi tiket ochish",
    "ticket:read:own": "O'zi ochgan tiketlarni ko'rish",
    "ticket:read:assigned": "O'ziga biriktirilgan tiketlarni ko'rish",
    "ticket:read:all": "Barcha tiketlarni ko'rish",
    "ticket:update:own": "O'z tiketini (ochiq holatda) tahrirlash",
    "ticket:cancel:own": "O'z tiketini bekor qilish",
    "ticket:comment": "Ko'rish huquqi bor tiketga izoh yozish",
    "ticket:progress": "Tiketni \"jarayonda\" holatiga o'tkazish (ABAC: faqat biriktirilgan)",
    "ticket:close": "Tiketni yopish (ABAC: faqat o'ziga biriktirilgan)",
    "ticket:assign": "Tiketni texnikka biriktirish",
    "account:manage": "O'z profili, paroli, 2FA va sessiyalarini boshqarish",
    "admin:users:read": "Foydalanuvchilar ro'yxatini ko'rish",
    "admin:roles:manage": "Rollarni berish/olish",
    "admin:users:block": "Foydalanuvchini bloklash/blokdan chiqarish",
    "admin:sessions:manage": "Faol sessiyalarni ko'rish va bekor qilish",
    "admin:audit:read": "Audit jurnalini ko'rish",
    "admin:impersonate": "Foydalanuvchi nomidan kirish (impersonation)",
}

BASE = ["ticket:create", "ticket:read:own", "ticket:update:own", "ticket:cancel:own", "ticket:comment", "account:manage"]

MATRIX = {
    "user": [*BASE],
    "technician": [*BASE, "ticket:read:assigned", "ticket:progress", "ticket:close"],
    "senior_technician": [*BASE, "ticket:read:assigned", "ticket:read:all", "ticket:progress", "ticket:close", "ticket:assign"],
    # Admin tiketlar ustida ishlamaydi (vazifalarni ajratish / eng kam imtiyoz) — faqat kuzatadi.
    "admin": [
        "ticket:read:all",
        "account:manage",
        "admin:users:read",
        "admin:roles:manage",
        "admin:users:block",
        "admin:sessions:manage",
        "admin:audit:read",
        "admin:impersonate",
    ],
}


def seed_rbac(db) -> None:
    """Rollar va ruxsatlarni bazaga sinxronlaydi (idempotent)."""
    with db.tx():
        for r in ROLES:
            db.run(
                "INSERT INTO roles(name, title, description) VALUES (?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET title = excluded.title, description = excluded.description",
                r["name"], r["title"], r["description"],
            )
        for name, desc in PERMISSIONS.items():
            db.run(
                "INSERT INTO permissions(name, description) VALUES (?, ?) "
                "ON CONFLICT(name) DO UPDATE SET description = excluded.description",
                name, desc,
            )
        db.run("DELETE FROM role_permissions")
        for role, perms in MATRIX.items():
            for p in perms:
                db.run(
                    "INSERT INTO role_permissions(role_id, permission_id) "
                    "SELECT r.id, p.id FROM roles r, permissions p WHERE r.name = ? AND p.name = ?",
                    role, p,
                )
