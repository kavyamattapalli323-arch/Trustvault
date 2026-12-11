'use strict';

const defaultDb = require('../src/db/pool');
const { logError } = require('../src/config/logger');
const { GENESIS_HASH, computeAuditHash } = require('../src/services/audit');

async function verifyAuditLog(db = defaultDb) {
  const { rows } = await db.query(
    `SELECT id, actor_id, action, document_id, created_at, prev_hash, hash
     FROM audit_log
     ORDER BY id ASC`
  );

  let expectedPrevHash = GENESIS_HASH;

  for (const row of rows) {
    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        checked: rows.length,
        brokenId: row.id,
        reason: `prev_hash mismatch (expected ${expectedPrevHash}, got ${row.prev_hash})`,
      };
    }

    const expectedHash = computeAuditHash({
      prevHash: row.prev_hash,
      actorId: row.actor_id,
      action: row.action,
      documentId: row.document_id,
      createdAt: row.created_at,
    });

    if (row.hash !== expectedHash) {
      return {
        valid: false,
        checked: rows.length,
        brokenId: row.id,
        reason: `hash mismatch (expected ${expectedHash}, got ${row.hash})`,
      };
    }

    expectedPrevHash = row.hash;
  }

  return {
    valid: true,
    checked: rows.length,
  };
}

if (require.main === module) {
  verifyAuditLog()
    .then(async (result) => {
      if (!result.valid) {
        console.error(
          `Audit log verification FAILED at entry ${result.brokenId}: ${result.reason}`
        );
        await defaultDb.pool.end();
        process.exit(1);
      }
      console.log(`Audit log valid (${result.checked} entries verified).`);
      await defaultDb.pool.end();
    })
    .catch(async (err) => {
      logError('verify-audit', err);
      await defaultDb.pool.end();
      process.exit(1);
    });
}

module.exports = {
  verifyAuditLog,
};
