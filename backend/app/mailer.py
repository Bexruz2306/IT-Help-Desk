"""Xat yuborish. SMTP sozlangan bo'lsa smtplib orqali, aks holda (dev rejim) xat backend/data/outbox/
papkasiga .txt fayl sifatida yoziladi. Bu fayllar audit jurnali emas va .gitignore da."""
from __future__ import annotations

import re
import smtplib
import time
from email.message import EmailMessage
from pathlib import Path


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
            with smtplib.SMTP(self.cfg.smtp_host, self.cfg.smtp_port, timeout=10) as s:
                s.starttls()
                if self.cfg.smtp_user:
                    s.login(self.cfg.smtp_user, self.cfg.smtp_pass)
                s.send_message(msg)
            return
        out = Path(self.cfg.outbox_dir)
        out.mkdir(parents=True, exist_ok=True)
        f = out / f"{time.strftime('%Y%m%d-%H%M%S')}_{re.sub(r'[^a-z0-9@.]', '_', to, flags=re.I)}.txt"
        f.write_text(f"To: {to}\nSubject: {subject}\n\n{text}\n", encoding="utf-8")
        print(f"[mail] Xat {f} fayliga yozildi (SMTP sozlanmagan)")
