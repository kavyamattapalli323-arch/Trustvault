'use strict';

const path = require('node:path');
const multer = require('multer');

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB

/**
 * Inspect file magic bytes rather than trusting client-supplied MIME types or extensions.
 * Supports PDF, PNG, and JPG/JPEG only.
 * @param {Buffer} buffer
 * @returns {{ mimeType: 'application/pdf' | 'image/png' | 'image/jpeg', ext: string } | null}
 */
function detectAllowedFileType(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0 || buffer.length > MAX_UPLOAD_BYTES) {
    return null;
  }

  // PDF: "%PDF-"
  if (
    buffer.length >= 5 &&
    buffer[0] === 0x25 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x44 &&
    buffer[3] === 0x46 &&
    buffer[4] === 0x2d
  ) {
    return { mimeType: 'application/pdf', ext: '.pdf' };
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return { mimeType: 'image/png', ext: '.png' };
  }

  // JPEG: FF D8 FF followed by a valid JPEG marker byte
  if (
    buffer.length >= 4 &&
    buffer[0] === 0xff &&
    buffer[1] === 0xd8 &&
    buffer[2] === 0xff &&
    buffer[3] >= 0xc0
  ) {
    return { mimeType: 'image/jpeg', ext: '.jpg' };
  }

  return null;
}

function sanitizeFilename(rawName, fallbackExt = '') {
  const base = path.basename(String(rawName || 'document'));
  const cleaned = base
    .replace(/[\r\n\t\x00-\x1f\x7f"\\/<>|:?*]/g, '_')
    .trim()
    .slice(0, 180);

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return `document${fallbackExt}`;
  }

  return cleaned;
}

function buildContentDisposition(dispositionType, filename) {
  const safeAscii = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const encoded = encodeURIComponent(filename);
  return `${dispositionType}; filename="${safeAscii}"; filename*=UTF-8''${encoded}`;
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
    fields: 10,
  },
});

function parseDocumentUpload(req, res, next) {
  upload.single('document')(req, res, (err) => {
    if (err) {
      if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
        req.uploadError = 'File exceeds the maximum allowed size of 5 MB.';
        return next();
      }
      if (err instanceof multer.MulterError) {
        req.uploadError = 'Invalid file upload request.';
        return next();
      }
      return next(err);
    }
    return next();
  });
}

module.exports = {
  MAX_UPLOAD_BYTES,
  detectAllowedFileType,
  sanitizeFilename,
  buildContentDisposition,
  parseDocumentUpload,
};
