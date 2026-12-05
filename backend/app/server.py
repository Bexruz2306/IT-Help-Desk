"""Ishga tushirish nuqtasi: uvicorn app.server:app --reload --port 8000"""
from .config import build_config
from .main import create_app

cfg = build_config()
if not cfg.google_enabled:
    print("Ogohlantirish: GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET .env da yo'q — Google orqali kirish o'chirilgan.")
if cfg.app_secret_ephemeral:
    print("Ogohlantirish: APP_SECRET .env da yo'q — vaqtinchalik kalit ishlatilmoqda (qayta ishga tushirishda TOTP sirlari o'qilmaydi).")

app = create_app(cfg)
