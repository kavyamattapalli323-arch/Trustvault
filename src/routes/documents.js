'use strict';

const express = require('express');
const { requireAuth } = require('../middleware/auth');
const { verifyCsrf } = require('../middleware/csrf');
const {
  parseDocumentUpload,
  detectAllowedFileType,
  sanitizeFilename,
  buildContentDisposition,
} = require('../middleware/upload');
const { createAuditService } = require('../services/audit');
const { createPermissionsService, isValidId } = require('../services/permissions');
const { createDocumentsService } = require('../services/documents');

function renderNotFound(res) {
  return res.status(404).render('error', {
    title: 'Not Found',
    status: 404,
    message: 'The requested document could not be found.',
  });
}

function sendProtectedFileHeaders(res, { mimeType, dispositionType, filename, length }) {
  res.set({
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Content-Type': mimeType,
    'Content-Disposition': buildContentDisposition(dispositionType, filename),
    'Content-Length': String(length),
  });
}

function createDocumentsRouter(options = {}) {
  const router = express.Router();
  const auditService = options.auditService || createAuditService();
  const permissionsService = options.permissionsService || createPermissionsService();
  const documentsService =
    options.documentsService || createDocumentsService({ auditService });

  router.get('/documents', requireAuth, async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const documents = await documentsService.listOwnedDocuments(req.session.user.id);
      const adminDocuments =
        req.session.user.role === 'admin'
          ? await documentsService.listAllActiveDocuments()
          : [];
      return res.render('documents', {
        title: 'My documents — TrustVault',
        documents,
        adminDocuments,
        error: null,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/shared', requireAuth, async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const documents = await documentsService.listSharedWithUser(req.session.user.id);
      return res.render('shared', {
        title: 'Shared with me — TrustVault',
        documents,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post(
    '/documents/upload',
    requireAuth,
    parseDocumentUpload,
    verifyCsrf,
    async (req, res, next) => {
      try {
        res.set('Cache-Control', 'no-store');

        const renderUploadError = async (status, message) => {
          const documents = await documentsService.listOwnedDocuments(req.session.user.id);
          const adminDocuments =
            req.session.user.role === 'admin'
              ? await documentsService.listAllActiveDocuments()
              : [];
          return res.status(status).render('documents', {
            title: 'My documents — TrustVault',
            documents,
            adminDocuments,
            error: message,
          });
        };

        if (req.uploadError) {
          return renderUploadError(400, req.uploadError);
        }

        if (!req.file || !req.file.buffer) {
          return renderUploadError(400, 'Please select a PDF, PNG, or JPG file to upload.');
        }

        const detected = detectAllowedFileType(req.file.buffer);
        if (!detected) {
          return renderUploadError(
            400,
            'Invalid file content. Only genuine PDF, PNG, or JPG files up to 5 MB are allowed.'
          );
        }

        const safeName = sanitizeFilename(req.file.originalname, detected.ext);

        await documentsService.uploadDocument({
          ownerId: req.session.user.id,
          originalFilename: safeName,
          mimeType: detected.mimeType,
          buffer: req.file.buffer,
        });

        return res.redirect('/documents');
      } catch (err) {
        return next(err);
      }
    }
  );

  router.get('/documents/:id/view', async (req, res, next) => {
    try {
      const auth = await permissionsService.authorizeDocument({
        user: req.session && req.session.user,
        documentId: req.params.id,
        requiredRight: 'view',
      });

      if (!auth.allowed) {
        return renderNotFound(res);
      }

      const content = await documentsService.getDocumentContent(auth.document.id);
      if (!content) {
        return renderNotFound(res);
      }

      await auditService.recordEvent({
        actorId: req.session.user.id,
        action: 'view',
        documentId: auth.document.id,
      });

      sendProtectedFileHeaders(res, {
        mimeType: auth.document.mime_type,
        dispositionType: 'inline',
        filename: auth.document.original_filename,
        length: content.length,
      });

      return res.status(200).send(content);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/documents/:id/download', async (req, res, next) => {
    try {
      const auth = await permissionsService.authorizeDocument({
        user: req.session && req.session.user,
        documentId: req.params.id,
        requiredRight: 'download',
      });

      if (!auth.allowed) {
        return renderNotFound(res);
      }

      const content = await documentsService.getDocumentContent(auth.document.id);
      if (!content) {
        return renderNotFound(res);
      }

      await auditService.recordEvent({
        actorId: req.session.user.id,
        action: 'download',
        documentId: auth.document.id,
      });

      sendProtectedFileHeaders(res, {
        mimeType: auth.document.mime_type,
        dispositionType: 'attachment',
        filename: auth.document.original_filename,
        length: content.length,
      });

      return res.status(200).send(content);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/documents/:id/manage', async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const auth = await permissionsService.authorizeDocument({
        user: req.session && req.session.user,
        documentId: req.params.id,
        requiredRight: 'manage',
      });

      if (!auth.allowed) {
        return renderNotFound(res);
      }

      const shares = await documentsService.listActiveSharesForDocument(auth.document.id);
      return res.render('document-manage', {
        title: `Manage ${auth.document.original_filename} — TrustVault`,
        document: auth.document,
        shares,
        error: null,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/documents/:id/share', verifyCsrf, async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const auth = await permissionsService.authorizeDocument({
        user: req.session && req.session.user,
        documentId: req.params.id,
        requiredRight: 'manage',
      });

      if (!auth.allowed) {
        return renderNotFound(res);
      }

      const targetEmail = (req.body && req.body.email) || '';
      const permission = (req.body && req.body.permission) || '';

      try {
        await documentsService.shareDocument({
          actorId: req.session.user.id,
          documentId: auth.document.id,
          documentOwnerId: auth.document.owner_id,
          targetEmail,
          permission,
        });
        return res.redirect(`/documents/${auth.document.id}/manage`);
      } catch (err) {
        if (err.code === 'VALIDATION_ERROR' || err.code === 'USER_NOT_FOUND') {
          const shares = await documentsService.listActiveSharesForDocument(auth.document.id);
          return res.status(400).render('document-manage', {
            title: `Manage ${auth.document.original_filename} — TrustVault`,
            document: auth.document,
            shares,
            error: err.message,
          });
        }
        throw err;
      }
    } catch (err) {
      return next(err);
    }
  });

  router.post('/documents/:id/revoke', verifyCsrf, async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const auth = await permissionsService.authorizeDocument({
        user: req.session && req.session.user,
        documentId: req.params.id,
        requiredRight: 'manage',
      });

      if (!auth.allowed) {
        return renderNotFound(res);
      }

      const targetUserId = (req.body && req.body.userId) || '';
      if (!isValidId(targetUserId)) {
        const shares = await documentsService.listActiveSharesForDocument(auth.document.id);
        return res.status(400).render('document-manage', {
          title: `Manage ${auth.document.original_filename} — TrustVault`,
          document: auth.document,
          shares,
          error: 'Invalid user ID.',
        });
      }

      await documentsService.revokeShare({
        actorId: req.session.user.id,
        documentId: auth.document.id,
        targetUserId,
      });

      return res.redirect(`/documents/${auth.document.id}/manage`);
    } catch (err) {
      return next(err);
    }
  });

  router.post('/documents/:id/delete', verifyCsrf, async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const auth = await permissionsService.authorizeDocument({
        user: req.session && req.session.user,
        documentId: req.params.id,
        requiredRight: 'manage',
      });

      if (!auth.allowed) {
        return renderNotFound(res);
      }

      await documentsService.softDeleteDocument({
        actorId: req.session.user.id,
        documentId: auth.document.id,
      });

      return res.redirect('/documents');
    } catch (err) {
      return next(err);
    }
  });

  router.get('/documents/:id/logs', async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const auth = await permissionsService.authorizeDocument({
        user: req.session && req.session.user,
        documentId: req.params.id,
        requiredRight: 'logs',
      });

      if (!auth.allowed) {
        return renderNotFound(res);
      }

      const logs = await auditService.listDocumentLogs(auth.document.id);
      return res.render('document-logs', {
        title: `Audit logs for ${auth.document.original_filename} — TrustVault`,
        document: auth.document,
        logs,
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}

module.exports = {
  createDocumentsRouter,
};
