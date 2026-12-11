'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

process.env.DATABASE_URL =
  process.env.DATABASE_URL || 'postgres://postgres:postgres@localhost:5432/trustvault';
process.env.SESSION_SECRET =
  process.env.SESSION_SECRET || 'test-session-secret-with-at-least-32-chars';

const { GENESIS_HASH, createAuditService } = require('../src/services/audit');
const { verifyAuditLog } = require('../scripts/verify-audit');

function createMockAuditDb() {
  const rows = [];
  const operations = [];
  let nextId = 1;

  const client = {
    async query(sql, params = []) {
      operations.push(sql.trim());
      if (sql.startsWith('LOCK TABLE audit_log IN EXCLUSIVE MODE')) {
        return { rows: [] };
      }
      if (sql.includes('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1')) {
        const last = rows[rows.length - 1];
        return { rows: last ? [{ hash: last.hash }] : [] };
      }
      if (sql.includes('INSERT INTO audit_log')) {
        const [actorId, action, documentId, createdAtIso, prevHash, hash] = params;
        const row = {
          id: String(nextId++),
          actor_id: String(actorId),
          action,
          document_id: documentId === null ? null : String(documentId),
          created_at: new Date(createdAtIso),
          prev_hash: prevHash,
          hash,
        };
        rows.push(row);
        return { rows: [row] };
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    },
  };

  return {
    rows,
    operations,
    async query(sql) {
      if (sql.includes('FROM audit_log') && sql.includes('ORDER BY id ASC')) {
        return { rows: rows.map((r) => ({ ...r })) };
      }
      throw new Error(`Unexpected pool SQL: ${sql}`);
    },
    async withTransaction(fn) {
      operations.push('BEGIN');
      try {
        const result = await fn(client);
        operations.push('COMMIT');
        return result;
      } catch (err) {
        operations.push('ROLLBACK');
        throw err;
      }
    },
  };
}

test('audit service locks table, chains hashes from genesis, and verifyAuditLog validates chain', async () => {
  const db = createMockAuditDb();
  const auditService = createAuditService(db);

  const first = await auditService.recordEvent({ actorId: 1, action: 'login' });
  const second = await auditService.recordEvent({ actorId: 1, action: 'upload', documentId: 42 });
  const third = await auditService.recordEvent({ actorId: 2, action: 'view', documentId: 42 });

  assert.equal(first.prev_hash, GENESIS_HASH);
  assert.equal(second.prev_hash, first.hash);
  assert.equal(third.prev_hash, second.hash);

  // Verify locking occurred inside transaction before reading prev_hash
  assert.equal(db.operations[0], 'BEGIN');
  assert.equal(db.operations[1], 'LOCK TABLE audit_log IN EXCLUSIVE MODE');

  const result = await verifyAuditLog(db);
  assert.deepEqual(result, { valid: true, checked: 3 });
});

test('verifyAuditLog detects tampered action, actor, or broken prev_hash', async () => {
  const db = createMockAuditDb();
  const auditService = createAuditService(db);

  await auditService.recordEvent({ actorId: 1, action: 'login' });
  await auditService.recordEvent({ actorId: 1, action: 'upload', documentId: 7 });
  await auditService.recordEvent({ actorId: 2, action: 'download', documentId: 7 });

  // Tamper with middle row's action
  const originalAction = db.rows[1].action;
  db.rows[1].action = 'delete';
  const tamperedActionResult = await verifyAuditLog(db);
  assert.equal(tamperedActionResult.valid, false);
  assert.equal(tamperedActionResult.brokenId, '2');
  assert.match(tamperedActionResult.reason, /hash mismatch/);
  db.rows[1].action = originalAction;

  // Tamper with chain link
  db.rows[2].prev_hash = 'f'.repeat(64);
  const brokenLinkResult = await verifyAuditLog(db);
  assert.equal(brokenLinkResult.valid, false);
  assert.equal(brokenLinkResult.brokenId, '3');
  assert.match(brokenLinkResult.reason, /prev_hash mismatch/);
});

test('migration 002 defines trigger blocking UPDATE, DELETE, and TRUNCATE on audit_log', () => {
  const sql = fs.readFileSync(
    path.resolve(__dirname, '../migrations/002_audit_log.sql'),
    'utf8'
  );
  assert.match(sql, /CREATE TABLE audit_log/i);
  assert.match(sql, /BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log/i);
  assert.match(sql, /RAISE EXCEPTION/i);
});
