'use strict';

const defaultDb = require('../db/pool');

const VALID_RIGHTS = new Set(['owner', 'manage', 'logs', 'view', 'download']);

function isValidId(value) {
  return typeof value === 'number'
    ? Number.isInteger(value) && value > 0
    : typeof value === 'string' && /^[1-9]\d*$/.test(value);
}

function createPermissionsService(db = defaultDb) {
  /**
   * Centralized deny-by-default authorization check.
   * Queries current document and active share state from the DB on every request
   * so revocations and soft-deletes take effect immediately.
   */
  async function authorizeDocument({ user, documentId, requiredRight }) {
    if (!user || !user.id || !VALID_RIGHTS.has(requiredRight) || !isValidId(documentId)) {
      return { allowed: false, document: null };
    }

    const { rows } = await db.query(
      `SELECT id, owner_id, original_filename, mime_type, size_bytes, created_at, deleted_at
       FROM documents
       WHERE id = $1 AND deleted_at IS NULL`,
      [String(documentId)]
    );

    const doc = rows[0];
    if (!doc) {
      return { allowed: false, document: null };
    }

    const isOwner = String(doc.owner_id) === String(user.id);
    const isAdmin = user.role === 'admin';

    if (requiredRight === 'owner') {
      return isOwner
        ? { allowed: true, document: doc, accessLevel: 'owner' }
        : { allowed: false, document: null };
    }

    if (requiredRight === 'manage' || requiredRight === 'logs') {
      if (isOwner || isAdmin) {
        return {
          allowed: true,
          document: doc,
          accessLevel: isOwner ? 'owner' : 'admin',
        };
      }
      return { allowed: false, document: null };
    }

    if (isOwner) {
      return { allowed: true, document: doc, accessLevel: 'owner' };
    }

    // For 'view' or 'download', check live unrevoked shares in the database.
    const shareRes = await db.query(
      `SELECT permission
       FROM document_shares
       WHERE document_id = $1
         AND shared_with_user_id = $2
         AND revoked_at IS NULL`,
      [String(doc.id), String(user.id)]
    );

    const share = shareRes.rows[0];
    if (!share) {
      return { allowed: false, document: null };
    }

    if (requiredRight === 'view' && (share.permission === 'view' || share.permission === 'download')) {
      return { allowed: true, document: doc, accessLevel: share.permission };
    }

    if (requiredRight === 'download' && share.permission === 'download') {
      return { allowed: true, document: doc, accessLevel: 'download' };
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
