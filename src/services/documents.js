'use strict';

const defaultDb = require('../db/pool');
const { createAuditService } = require('./audit');
const { normalizeEmail } = require('./users');

const VALID_SHARE_PERMISSIONS = new Set(['view', 'download']);

function createDocumentsService(options = {}) {
  const db = options.db || defaultDb;
  const auditService = options.auditService || createAuditService(db);

  async function uploadDocument({ ownerId, originalFilename, mimeType, buffer }) {
    return db.withTransaction(async (client) => {
      const { rows } = await client.query(
        `INSERT INTO documents (owner_id, original_filename, mime_type, size_bytes, content)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, owner_id, original_filename, mime_type, size_bytes, created_at`,
        [ownerId, originalFilename, mimeType, buffer.length, buffer]
      );

      const doc = rows[0];

      await auditService.recordEvent(
        {
          actorId: ownerId,
          action: 'upload',
          documentId: doc.id,
        },
        client
      );

      return doc;
    });
  }

  async function listOwnedDocuments(ownerId) {
    const { rows } = await db.query(
      `SELECT id, owner_id, original_filename, mime_type, size_bytes, created_at
       FROM documents
       WHERE owner_id = $1 AND deleted_at IS NULL
       ORDER BY created_at DESC, id DESC`,
      [String(ownerId)]
    );
    return rows;
  }

  async function listAllActiveDocuments() {
    const { rows } = await db.query(
      `SELECT d.id, d.owner_id, u.email AS owner_email, d.original_filename, d.mime_type, d.size_bytes, d.created_at
       FROM documents d
       JOIN users u ON u.id = d.owner_id
       WHERE d.deleted_at IS NULL
       ORDER BY d.created_at DESC, d.id DESC`
    );
    return rows;
  }

  async function listSharedWithUser(userId) {
    const { rows } = await db.query(
      `SELECT d.id, d.original_filename, d.mime_type, d.size_bytes, d.created_at,
              u.email AS owner_email, s.permission
       FROM document_shares s
       JOIN documents d ON d.id = s.document_id
       JOIN users u ON u.id = d.owner_id
       WHERE s.shared_with_user_id = $1
         AND s.revoked_at IS NULL
         AND d.deleted_at IS NULL
       ORDER BY s.created_at DESC, d.id DESC`,
      [String(userId)]
    );
    return rows;
  }

  async function listActiveSharesForDocument(documentId) {
    const { rows } = await db.query(
      `SELECT s.id, s.shared_with_user_id, u.email AS shared_with_email, s.permission, s.created_at
       FROM document_shares s
       JOIN users u ON u.id = s.shared_with_user_id
       WHERE s.document_id = $1
         AND s.revoked_at IS NULL
       ORDER BY s.created_at DESC, s.id DESC`,
      [String(documentId)]
    );
    return rows;
  }

  async function getDocumentContent(documentId) {
    const { rows } = await db.query(
      'SELECT content FROM documents WHERE id = $1 AND deleted_at IS NULL',
      [String(documentId)]
    );
    return rows[0] ? rows[0].content : null;
  }

  async function shareDocument({ actorId, documentId, documentOwnerId, targetEmail, permission }) {
    if (!VALID_SHARE_PERMISSIONS.has(permission)) {
      const err = new Error('Share permission must be either view or download.');
      err.code = 'VALIDATION_ERROR';
      throw err;
    }

    const email = normalizeEmail(targetEmail);
    if (!email) {
      const err = new Error('Please enter a recipient email address.');
      err.code = 'VALIDATION_ERROR';
      throw err;
    }

    return db.withTransaction(async (client) => {
      const userRes = await client.query(
        'SELECT id, email FROM users WHERE email = $1',
        [email]
      );
      const targetUser = userRes.rows[0];
      if (!targetUser) {
        const err = new Error('No registered user found with that email.');
        err.code = 'USER_NOT_FOUND';
        throw err;
      }

      if (String(targetUser.id) === String(documentOwnerId)) {
        const err = new Error('You cannot share a document with its owner.');
        err.code = 'VALIDATION_ERROR';
        throw err;
      }

      const existingRes = await client.query(
        `SELECT id FROM document_shares
         WHERE document_id = $1 AND shared_with_user_id = $2 AND revoked_at IS NULL`,
        [String(documentId), String(targetUser.id)]
      );

      let share;
      if (existingRes.rows[0]) {
        const updated = await client.query(
          `UPDATE document_shares
           SET permission = $1, created_by = $2, created_at = NOW()
           WHERE id = $3
           RETURNING id, document_id, shared_with_user_id, permission, created_at`,
          [permission, String(actorId), String(existingRes.rows[0].id)]
        );
        share = updated.rows[0];
      } else {
        const inserted = await client.query(
          `INSERT INTO document_shares (document_id, shared_with_user_id, permission, created_by)
           VALUES ($1, $2, $3, $4)
           RETURNING id, document_id, shared_with_user_id, permission, created_at`,
          [String(documentId), String(targetUser.id), permission, String(actorId)]
        );
        share = inserted.rows[0];
      }

      await auditService.recordEvent(
        {
          actorId,
          action: 'share',
          documentId,
        },
        client
      );

      return share;
    });
  }

  async function revokeShare({ actorId, documentId, targetUserId }) {
    return db.withTransaction(async (client) => {
      const { rows } = await client.query(
        `UPDATE document_shares
         SET revoked_at = NOW()
         WHERE document_id = $1
           AND shared_with_user_id = $2
           AND revoked_at IS NULL
         RETURNING id, document_id, shared_with_user_id, permission, revoked_at`,
        [String(documentId), String(targetUserId)]
      );

      const revoked = rows[0];
      if (!revoked) {
        return null;
      }

      await auditService.recordEvent(
        {
          actorId,
          action: 'revoke',
          documentId,
        },
        client
      );

      return revoked;
    });
  }

  async function softDeleteDocument({ actorId, documentId }) {
    return db.withTransaction(async (client) => {
      const { rows } = await client.query(
        `UPDATE documents
         SET deleted_at = NOW()
         WHERE id = $1 AND deleted_at IS NULL
         RETURNING id, deleted_at`,
        [String(documentId)]
      );

      const deleted = rows[0];
      if (!deleted) {
        return null;
      }

      await client.query(
        `UPDATE document_shares
         SET revoked_at = NOW()
         WHERE document_id = $1 AND revoked_at IS NULL`,
        [String(documentId)]
      );

      await auditService.recordEvent(
        {
          actorId,
          action: 'delete',
          documentId,
        },
        client
      );

      return deleted;
    });
  }

  return {
    uploadDocument,
    listOwnedDocuments,
    listAllActiveDocuments,
    listSharedWithUser,
    listActiveSharesForDocument,
    getDocumentContent,
    shareDocument,
    revokeShare,
    softDeleteDocument,
  };
}

module.exports = {
  VALID_SHARE_PERMISSIONS,
  createDocumentsService,
};
