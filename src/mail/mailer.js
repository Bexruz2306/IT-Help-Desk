'use strict';
// Xat yuborish. SMTP sozlangan bo'lsa nodemailer orqali, aks holda (dev rejim) xat
// data/outbox/ papkasiga .txt fayl sifatida yoziladi. Bu fayllar audit jurnali emas va
// .gitignore da — repozitoriyga tushmaydi.
const fs = require('node:fs');
const path = require('node:path');

function createMailer(cfg) {
  const sent = []; // testlar uchun
  let transport = null;
  if (cfg.mail.host) {
    const nodemailer = require('nodemailer');
    transport = nodemailer.createTransport({
      host: cfg.mail.host,
      port: cfg.mail.port,
      secure: cfg.mail.port === 465,
      auth: cfg.mail.user ? { user: cfg.mail.user, pass: cfg.mail.pass } : undefined,
    });
  }

  async function send({ to, subject, text }) {
    sent.push({ to, subject, text, at: Date.now() });
    if (transport) {
      await transport.sendMail({ from: cfg.mail.from, to, subject, text });
      return;
    }
    if (cfg.env === 'test') return;
    fs.mkdirSync(cfg.mail.outboxDir, { recursive: true });
    const file = path.join(cfg.mail.outboxDir, `${new Date().toISOString().replace(/[:.]/g, '-')}_${to.replace(/[^a-z0-9@.]/gi, '_')}.txt`);
    fs.writeFileSync(file, `To: ${to}\nSubject: ${subject}\n\n${text}\n`, 'utf8');
    console.log(`[mail] Xat ${path.resolve(file)} fayliga yozildi (SMTP sozlanmagan)`);
  }

  return { send, sent };
}

module.exports = { createMailer };
