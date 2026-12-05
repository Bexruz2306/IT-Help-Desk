'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { seedRbac } = require('./rbac-seed');

/** SQLite ulanishini ochadi, sxemani qo'llaydi va RBAC ma'lumotlarini sinxronlaydi. */
function openDatabase(file) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  const raw = new DatabaseSync(file);
  raw.exec('PRAGMA journal_mode = WAL;');
  raw.exec(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));

  // Qulay yordamchilar. Barcha so'rovlar parametrlangan (SQL injection'ga qarshi).
  const db = {
    raw,
    get: (sql, ...p) => raw.prepare(sql).get(...p),
    all: (sql, ...p) => raw.prepare(sql).all(...p),
    run: (sql, ...p) => raw.prepare(sql).run(...p),
    exec: (sql) => raw.exec(sql),
    tx(fn) {
      raw.exec('BEGIN IMMEDIATE');
      try {
        const r = fn();
        raw.exec('COMMIT');
        return r;
      } catch (e) {
        raw.exec('ROLLBACK');
        throw e;
      }
    },
    close: () => raw.close(),
  };
  seedRbac(db);
  return db;
}

module.exports = { openDatabase };
