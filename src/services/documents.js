'use strict';

const defaultDb = require('../db/pool');
const { createAuditService } = require('./audit');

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
       WHERE owner_id = $1
       ORDER BY created_at DESC, id DESC`,
      [ownerId]
    );
    return rows;
  }

  async function getDocumentContent(documentId) {
    const { rows } = await db.query(
      'SELECT content FROM documents WHERE id = $1',
      [String(documentId)]
    );
    return rows[0] ? rows[0].content : null;
  }

  return {
    uploadDocument,
    listOwnedDocuments,
    getDocumentContent,
  };
}

module.exports = {
  createDocumentsService,
};
