'use strict';

const { rateLimit } = require('express-rate-limit');

function attachCurrentUser(req, res, next) {
  res.locals.currentUser = (req.session && req.session.user) || null;
  next();
}

function requireAuth(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.redirect('/login');
  }
  return next();
}

function redirectIfAuthenticated(req, res, next) {
  if (req.session && req.session.user) {
    return res.redirect('/');
  }
  return next();
}

function createLoginRateLimiter(options = {}) {
  return rateLimit({
    windowMs: options.windowMs || 15 * 60 * 1000,
    limit: options.limit || 10,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res) => {
      res.status(429).render('login', {
        title: 'Log in — TrustVault',
        error: 'Too many login attempts. Please wait a few minutes and try again.',
        email: (req.body && req.body.email) || '',
      });
    },
  });
}

module.exports = {
  attachCurrentUser,
  requireAuth,
  redirectIfAuthenticated,
  createLoginRateLimiter,
};
