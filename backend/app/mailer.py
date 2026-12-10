"""Xat yuborish. SMTP sozlangan bo'lsa smtplib orqali, aks holda (dev rejim) xat backend/data/outbox/
papkasiga .txt fayl sifatida yoziladi. Bu fayllar audit jurnali emas va .gitignore da.

SMTP xati fonda (alohida oqimda) yuboriladi: so'rov SMTP javobini kutmaydi va SMTP xatosi so'rovga
o'tmaydi. Aks holda faqat mavjud emaillar uchun javob sekinlashardi yoki 500 qaytarardi — bu esa
parolni tiklash / ro'yxatdan o'tishda email mavjudligini oshkor qilardi (A10)."""
from __future__ import annotations

import logging
import re
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage
from pathlib import Path

log = logging.getLogger("helpdesk.mail")


class Mailer:
    def __init__(self, cfg):
        self.cfg = cfg
        self.sent: list[dict] = []  # testlar uchun

    def send(self, to: str, subject: str, text: str) -> None:
        self.sent.append({"to": to, "subject": subject, "text": text})
        if self.cfg.env == "test":
            return
        if self.cfg.smtp_host:
            msg = EmailMessage()
            msg["From"], msg["To"], msg["Subject"] = self.cfg.mail_from, to, subject
            msg.set_content(text)
            threading.Thread(target=self._smtp_send, args=(msg,), daemon=True).start()
            return
        out = Path(self.cfg.outbox_dir)
        out.mkdir(parents=True, exist_ok=True)
        f = out / f"{time.strftime('%Y%m%d-%H%M%S')}_{re.sub(r'[^a-z0-9@.]', '_', to, flags=re.I)}.txt"
        f.write_text(f"To: {to}\nSubject: {subject}\n\n{text}\n", encoding="utf-8")
        print(f"[mail] Xat {f} fayliga yozildi (SMTP sozlanmagan)")

    def _smtp_send(self, msg: EmailMessage) -> None:
        port = int(self.cfg.smtp_port or 587)
        context = ssl.create_default_context()
        try:
            if port == 465:
                with smtplib.SMTP_SSL(self.cfg.smtp_host, port, timeout=20, context=context) as s:
                    if self.cfg.smtp_user:
                        s.login(self.cfg.smtp_user, self.cfg.smtp_pass)
                    s.send_message(msg)
            else:
                with smtplib.SMTP(self.cfg.smtp_host, port, timeout=20) as s:
                    s.ehlo()
                    s.starttls(context=context)
                    s.ehlo()
                    if self.cfg.smtp_user:
                        s.login(self.cfg.smtp_user, self.cfg.smtp_pass)
                    s.send_message(msg)
            log.info("[mail] yuborildi: %s", msg["Subject"])
        except Exception as e:  # noqa: BLE001 — xato so'rovga o'tmasligi kerak
            # Xat matni (tokenli havola) va SMTP paroli jurnalga yozilmaydi (D2)
            log.error("[mail] yuborilmadi (%s): %s | Sabab: %s", type(e).__name__, msg["Subject"], e)