'use strict';

const crypto = require('node:crypto');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}

function rotateCsrfToken(session) {
  const token = generateCsrfToken();
  if (session) {
    session.csrfToken = token;
  }
  return token;
}

function ensureCsrfToken(req, res, next) {
  if (!req.session) {
    return next(new Error('Session middleware must run before CSRF middleware'));
  }

  if (!req.session.csrfToken) {
    req.session.csrfToken = generateCsrfToken();
  }

  res.locals.csrfToken = req.session.csrfToken;
  return next();
}

function tokensMatch(expected, actual) {
  if (typeof expected !== 'string' || typeof actual !== 'string') {
    return false;
  }

  const expectedBuf = Buffer.from(expected, 'utf8');
  const actualBuf = Buffer.from(actual, 'utf8');

  if (expectedBuf.length === 0 || expectedBuf.length !== actualBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

function verifyCsrf(req, res, next) {
  if (SAFE_METHODS.has(req.method)) {
    return next();
  }

  const expected = req.session && req.session.csrfToken;
  const supplied =
    (req.body && req.body._csrf) || req.get('x-csrf-token') || '';

  if (!tokensMatch(expected, supplied)) {
    return res.status(403).render('error', {
      title: 'Forbidden',
      status: 403,
      message: 'Invalid or missing CSRF token. Please reload the form and try again.',
    });
  }

  return next();
}

module.exports = {
  ensureCsrfToken,
  verifyCsrf,
  rotateCsrfToken,
};
