'use strict';

const crypto = require('node:crypto');
const defaultDb = require('../db/pool');

const GENESIS_HASH = '0'.repeat(64);

function toIsoTimestamp(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`Invalid timestamp for audit log: ${value}`);
  }
  return date.toISOString();
}

function computeAuditHash({ prevHash, actorId, action, documentId = null, createdAt }) {
  const payload = JSON.stringify([
    String(prevHash),
    String(actorId),
    String(action),
    documentId === null || documentId === undefined ? null : String(documentId),
    toIsoTimestamp(createdAt),
  ]);

  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

function createAuditService(db = defaultDb) {
  async function appendWithClient(client, { actorId, action, documentId = null }) {
    if (!actorId) {
      throw new Error('Audit log requires actorId');
    }
    if (!action || typeof action !== 'string') {
      throw new Error('Audit log requires action');
    }

    // Serialize writers so two concurrent transactions cannot fork the hash chain.
    await client.query('LOCK TABLE audit_log IN EXCLUSIVE MODE');

    const latest = await client.query(
      'SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1'
    );
    const prevHash = latest.rows[0] ? latest.rows[0].hash : GENESIS_HASH;
    const createdAt = new Date();
    const createdAtIso = createdAt.toISOString();
    const hash = computeAuditHash({
      prevHash,
      actorId,
      action,
      documentId,
      createdAt: createdAtIso,
    });

    const { rows } = await client.query(
      `INSERT INTO audit_log (actor_id, action, document_id, created_at, prev_hash, hash)
       VALUES ($1, $2, $3, $4::timestamptz, $5, $6)
       RETURNING id, actor_id, action, document_id, created_at, prev_hash, hash`,
      [actorId, action, documentId, createdAtIso, prevHash, hash]
    );

    return rows[0];
  }

  async function recordEvent(event, client = null) {
    if (client) {
      return appendWithClient(client, event);
    }
    return db.withTransaction((txClient) => appendWithClient(txClient, event));
  }

  async function listDocumentLogs(documentId) {
    const { rows } = await db.query(
      `SELECT a.id, a.actor_id, u.email AS actor_email, a.action, a.document_id, a.created_at, a.prev_hash, a.hash
       FROM audit_log a
       JOIN users u ON u.id = a.actor_id
       WHERE a.document_id = $1
       ORDER BY a.id DESC`,
      [String(documentId)]
    );
    return rows;
  }

  return {
    recordEvent,
    listDocumentLogs,
  };
}

module.exports = {
  GENESIS_HASH,
  computeAuditHash,
  createAuditService,
};
