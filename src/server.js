'use strict';
const { buildConfig } = require('./config');
const { createApp } = require('./app');

const cfg = buildConfig();
const app = createApp({ config: cfg });
const { sessionStore } = app.locals.ctx;

// Muddati o'tgan sessiyalarni davriy tozalash (B3)
setInterval(() => sessionStore.purgeExpired(), 5 * 60 * 1000).unref();

app.listen(cfg.port, () => {
  console.log(`IT Help Desk: ${cfg.baseUrl}`);
  if (!cfg.googleEnabled) console.log("Ogohlantirish: GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET .env da yo'q — Google orqali kirish o'chirilgan.");
  if (cfg.appSecretEphemeral) console.log("Ogohlantirish: APP_SECRET .env da yo'q — vaqtinchalik kalit ishlatilmoqda (qayta ishga tushirishda TOTP sirlari o'qilmaydi).");
});
