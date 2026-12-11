'use strict';

const defaultDb = require('../db/pool');

const VALID_RIGHTS = new Set(['owner', 'view', 'download']);

function isValidId(value) {
  return typeof value === 'number'
    ? Number.isInteger(value) && value > 0
    : typeof value === 'string' && /^[1-9]\d*$/.test(value);
}

function createPermissionsService(db = defaultDb) {
  /**
   * Centralized deny-by-default authorization check for 'owner', 'view', and 'download'.
   * Always enforced on the server; callers return 404 when allowed is false.
   */
  async function authorizeDocument({ user, documentId, requiredRight }) {
    if (!user || !user.id || !VALID_RIGHTS.has(requiredRight) || !isValidId(documentId)) {
      return { allowed: false, document: null };
    }

    const { rows } = await db.query(
      `SELECT id, owner_id, original_filename, mime_type, size_bytes, created_at
       FROM documents
       WHERE id = $1`,
      [String(documentId)]
    );

    const doc = rows[0];
    if (!doc) {
      return { allowed: false, document: null };
    }

    if (String(doc.owner_id) === String(user.id)) {
      return { allowed: true, document: doc, accessLevel: 'owner' };
    }

    return { allowed: false, document: null };
  }

  return {
    authorizeDocument,
  };
}

module.exports = {
  VALID_RIGHTS,
  isValidId,
  createPermissionsService,
};
