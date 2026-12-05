"""Barcha sozlamalar .env dan o'qiladi. Maxfiy qiymatlar (client_secret, APP_SECRET) kodda saqlanmaydi (D2)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]  # repozitoriy ildizi
load_dotenv(ROOT / ".env")


def _int(name: str, default: int) -> int:
    v = os.getenv(name, "")
    return int(v) if v.strip() else default


@dataclass
class Config:
    env: str = "development"
    base_url: str = "http://localhost:5173"  # foydalanuvchi ko'radigan manzil (frontend)
    db_file: str = str(ROOT / "backend" / "data" / "helpdesk.db")
    app_secret: str = ""
    app_secret_ephemeral: bool = False

    cookie_name: str = "hd_sid"
    cookie_secure: bool = True  # Chrome/Firefox localhost'ni xavfsiz kontekst deb hisoblaydi
    cookie_samesite: str = "Lax"  # Strict bo'lsa Google'dan qaytishda cookie yuborilmaydi

    session_idle_s: int = 30 * 60  # B3
    session_absolute_s: int = 8 * 60 * 60

    bcrypt_cost: int = 12  # A2: cost >= 12
    password_min: int = 10  # A3
    password_max_bytes: int = 72

    lock_max_failures: int = 5  # A8
    lock_seconds: int = 15 * 60
    ip_max_failures: int = 30
    throttle_window_s: int = 15 * 60

    reset_ttl_s: int = 15 * 60  # A10
    verify_ttl_s: int = 24 * 60 * 60

    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = ""
    google_flow_ttl_s: int = 10 * 60

    impersonation_max_s: int = 30 * 60

    # Frontend Netlify'da bo'lsa: bo'sh bo'lmasa, /api ga faqat Netlify imzolagan (x-nf-sign) so'rovlar qabul qilinadi
    netlify_proxy_secret: str = ""

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_pass: str = ""
    mail_from: str = "IT Help Desk <no-reply@helpdesk.local>"
    outbox_dir: str = str(ROOT / "backend" / "data" / "outbox")
    frontend_dist: str = str(ROOT / "frontend" / "dist")

    extra: dict = field(default_factory=dict)

    @property
    def google_enabled(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    @property
    def origin(self) -> str:
        from urllib.parse import urlsplit

        u = urlsplit(self.base_url)
        return f"{u.scheme}://{u.netloc}"


def build_config(**overrides) -> Config:
    base_url = os.getenv("BASE_URL", "http://localhost:5173").rstrip("/")
    cfg = Config(
        env=os.getenv("APP_ENV", "development"),
        base_url=base_url,
        db_file=os.getenv("DB_FILE") or Config.db_file,
        app_secret=os.getenv("APP_SECRET", ""),
        cookie_secure=os.getenv("COOKIE_SECURE", "true").lower() != "false",
        session_idle_s=_int("SESSION_IDLE_MINUTES", 30) * 60,
        session_absolute_s=_int("SESSION_ABSOLUTE_HOURS", 8) * 3600,
        google_client_id=os.getenv("GOOGLE_CLIENT_ID", ""),
        google_client_secret=os.getenv("GOOGLE_CLIENT_SECRET", ""),
        google_redirect_uri=os.getenv("GOOGLE_REDIRECT_URI") or f"{base_url}/api/auth/google/callback",
        smtp_host=os.getenv("SMTP_HOST", ""),
        smtp_port=_int("SMTP_PORT", 587),
        smtp_user=os.getenv("SMTP_USER", ""),
        smtp_pass=os.getenv("SMTP_PASS", ""),
        mail_from=os.getenv("MAIL_FROM") or Config.mail_from,
        netlify_proxy_secret=os.getenv("NETLIFY_PROXY_SECRET", ""),
    )
    for k, v in overrides.items():
        setattr(cfg, k, v)
    if len(cfg.app_secret) < 32:
        if cfg.env == "production":
            raise RuntimeError("APP_SECRET .env da kamida 32 belgi bo'lishi shart")
        cfg.app_secret = cfg.app_secret or secrets.token_hex(32)
        cfg.app_secret_ephemeral = True
    return cfg
