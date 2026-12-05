'use strict';
// D1: kirish, chiqish, muvaffaqiyatsiz urinish, rol o'zgarishi, ruxsat rad etilishi jurnalga yoziladi
//     (vaqt, foydalanuvchi, IP, natija).
// D2: jurnalga parol, token, kod va maxfiy kalitlar yozilmaydi — redact() ularni olib tashlaydi.
// Qo'shimcha: har bir yozuv oldingisining xeshini o'z ichiga oladi (hash chain), shuning uchun
// bazada qo'lda o'zgartirilgan yozuv verifyChain() orqali aniqlanadi.
const { sha256 } = require('../security/crypto-utils');

const SENSITIVE = /pass|token|secret|code|otp|totp|cookie|sid|verifier|nonce|state|authorization|hash/i;
const GENESIS = '0'.repeat(64);

function redact(value, depth = 0) {
  if (value === null || value === undefined || depth > 4) return value;
  if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = SENSITIVE.test(k) ? '[REDACTED]' : redact(v, depth + 1);
    return out;
  }
  if (typeof value === 'string' && value.length > 500) return `${value.slice(0, 500)}…`;
  return value;
}

const FIELDS = ['ts', 'event', 'result', 'user_id', 'impersonator_id', 'target_type', 'target_id', 'ip', 'user_agent', 'details'];
const rowHash = (prev, row) => sha256(prev + JSON.stringify(FIELDS.map((f) => row[f] ?? null)));

function createAudit(db) {
  function write(entry) {
    const row = {
      ts: Date.now(),
      event: entry.event,
      result: entry.result || 'info',
      user_id: entry.userId ?? null,
      impersonator_id: entry.impersonatorId ?? null,
      target_type: entry.targetType ?? null,
      target_id: entry.targetId === undefined || entry.targetId === null ? null : String(entry.targetId),
      ip: entry.ip ?? null,
      user_agent: entry.userAgent ? String(entry.userAgent).slice(0, 200) : null,
      details: entry.details ? JSON.stringify(redact(entry.details)) : null,
    };
    db.tx(() => {
      const last = db.get('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1');
      const prev = last ? last.hash : GENESIS;
      const hash = rowHash(prev, row);
      db.run(
        `INSERT INTO audit_log(ts, event, result, user_id, impersonator_id, target_type, target_id, ip, user_agent, details, prev_hash, hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ...FIELDS.map((f) => row[f]), prev, hash,
      );
    });
  }

  /**
   * So'rov kontekstidan yozish. Impersonation paytida user_id = foydalanuvchi (kimning nomidan),
   * impersonator_id = haqiqiy admin — ikkala ID ham yoziladi (16-variant talabi).
   */
  function log(req, event, result, extra = {}) {
    write({
      event,
      result,
      userId: extra.userId !== undefined ? extra.userId : req?.user?.id ?? null,
      impersonatorId: extra.impersonatorId !== undefined ? extra.impersonatorId : req?.impersonator?.id ?? null,
      targetType: extra.targetType,
      targetId: extra.targetId,
      ip: req?.ip,
      userAgent: req?.get?.('user-agent'),
      details: extra.details,
    });
  }

  /** Zanjir yaxlitligini tekshiradi. Buzilgan birinchi yozuv ID sini qaytaradi yoki null. */
  function verifyChain() {
    let prev = GENESIS;
    for (const row of db.all('SELECT * FROM audit_log ORDER BY id')) {
      if (row.prev_hash !== prev || rowHash(prev, row) !== row.hash) return { ok: false, brokenAt: row.id };
      prev = row.hash;
    }
    return { ok: true, brokenAt: null };
  }

  return { write, log, verifyChain };
}

module.exports = { createAudit, redact };
