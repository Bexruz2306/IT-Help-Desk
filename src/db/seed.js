'use strict';
// Demo ma'lumotlar: har bir rol uchun foydalanuvchi va bir nechta tiket.
// Parol .env dagi SEED_DEMO_PASSWORD dan olinadi; bo'lmasa tasodifiy yaratilib konsolga chiqariladi.
const crypto = require('node:crypto');
const { buildConfig } = require('../config');
const { openDatabase } = require('./index');
const { hashPassword, checkPasswordPolicy } = require('../security/password');

async function seedDemo(db, password, cost = 12) {
  const hash = await hashPassword(password, cost);
  const now = Date.now();
  const users = [
    ['admin@helpdesk.local', 'Admin Adminov', ['admin']],
    ['senior@helpdesk.local', 'Sardor Katta-texnik', ['senior_technician']],
    ['tech1@helpdesk.local', 'Tohir Texnik', ['technician']],
    ['tech2@helpdesk.local', 'Timur Texnik', ['technician']],
    ['user1@helpdesk.local', 'Umid Foydalanuvchi', ['user']],
    ['user2@helpdesk.local', 'Ulug\'bek Foydalanuvchi', ['user']],
  ];
  const ids = {};
  db.tx(() => {
    for (const [email, name, roles] of users) {
      const exists = db.get('SELECT id FROM users WHERE email = ?', email);
      if (exists) {
        ids[email] = exists.id;
        continue;
      }
      const id = Number(
        db.run('INSERT INTO users(email, display_name, password_hash, email_verified, created_at, password_changed_at) VALUES (?, ?, ?, 1, ?, ?)', email, name, hash, now, now).lastInsertRowid,
      );
      for (const r of roles) db.run('INSERT INTO user_roles(user_id, role_id, granted_at) SELECT ?, id, ? FROM roles WHERE name = ?', id, now, r);
      ids[email] = id;
    }
    if (!db.get('SELECT 1 FROM tickets LIMIT 1')) {
      const t = (title, desc, cat, pr, by, to, status = 'open') =>
        db.run('INSERT INTO tickets(title, description, category, priority, status, created_by, assignee_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', title, desc, cat, pr, status, by, to, now, now);
      t('Printer chop etmayapti', '3-qavatdagi HP printer qog\'oz tiqilib qolgan deb ko\'rsatmoqda.', 'hardware', 'medium', ids['user1@helpdesk.local'], ids['tech1@helpdesk.local']);
      t('VPN ulanmayapti', 'Uydan ishlaganda VPN "authentication failed" xatosini beradi.', 'network', 'high', ids['user1@helpdesk.local'], ids['tech2@helpdesk.local'], 'in_progress');
      t('1C dasturiga kirish huquqi', 'Buxgalteriya bo\'limiga o\'tdim, 1C ga kirish kerak.', 'access', 'low', ids['user2@helpdesk.local'], null);
      t('Monitor miltillayapti', 'Ikkinchi monitor har 5 daqiqada o\'chib yonadi.', 'hardware', 'low', ids['user2@helpdesk.local'], ids['tech1@helpdesk.local']);
    }
  });
  return ids;
}

if (require.main === module) {
  (async () => {
    const cfg = buildConfig();
    const db = openDatabase(cfg.dbFile);
    let password = process.env.SEED_DEMO_PASSWORD;
    let generated = false;
    if (!password) {
      password = `Hd-${crypto.randomBytes(9).toString('base64url')}`;
      generated = true;
    }
    const errs = checkPasswordPolicy(password);
    if (errs.length) throw new Error(`SEED_DEMO_PASSWORD siyosatga mos emas: ${errs.join('; ')}`);
    await seedDemo(db, password, cfg.password.bcryptCost);
    console.log('Demo foydalanuvchilar: admin@, senior@, tech1@, tech2@, user1@, user2@ (helpdesk.local)');
    if (generated) console.log(`Yaratilgan parol (faqat bir marta ko'rsatiladi): ${password}`);
    db.close();
  })().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}

module.exports = { seedDemo };
