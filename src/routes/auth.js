'use strict';

const express = require('express');
const {
  redirectIfAuthenticated,
  createLoginRateLimiter,
} = require('../middleware/auth');
const { rotateCsrfToken, verifyCsrf } = require('../middleware/csrf');
const { SESSION_COOKIE_NAME, getCookieOptions } = require('../middleware/session');
const { createUsersService } = require('../services/users');
const { createAuditService } = require('../services/audit');

function establishSession(req, user) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((regenErr) => {
      if (regenErr) {
        return reject(regenErr);
      }
      req.session.user = {
        id: user.id,
        email: user.email,
        role: user.role,
      };
      rotateCsrfToken(req.session);
      req.session.save((saveErr) => {
        if (saveErr) {
          return reject(saveErr);
        }
        return resolve();
      });
    });
  });
}

function createAuthRouter(options = {}) {
  const router = express.Router();
  const usersService = options.usersService || createUsersService();
  const auditService = options.auditService || createAuditService();
  const loginLimiter = options.loginLimiter || createLoginRateLimiter();

  router.get('/signup', redirectIfAuthenticated, (req, res) => {
    res.render('signup', {
      title: 'Sign up — TrustVault',
      error: null,
      email: '',
    });
  });

  router.post('/signup', verifyCsrf, redirectIfAuthenticated, async (req, res, next) => {
    const email = (req.body && req.body.email) || '';
    const password = (req.body && req.body.password) || '';

    try {
      const user = await usersService.createUser({ email, password });
      await establishSession(req, user);
      return res.redirect('/');
    } catch (err) {
      if (err.code === 'VALIDATION_ERROR' || err.code === 'EMAIL_EXISTS') {
        return res.status(400).render('signup', {
          title: 'Sign up — TrustVault',
          error: err.message,
          email,
        });
      }
      return next(err);
    }
  });

  router.get('/login', redirectIfAuthenticated, (req, res) => {
    res.render('login', {
      title: 'Log in — TrustVault',
      error: null,
      email: '',
    });
  });

  router.post('/login', verifyCsrf, redirectIfAuthenticated, loginLimiter, async (req, res, next) => {
    const email = (req.body && req.body.email) || '';
    const password = (req.body && req.body.password) || '';

    try {
      const user = await usersService.authenticateUser({ email, password });
      if (!user) {
        return res.status(401).render('login', {
          title: 'Log in — TrustVault',
          error: 'Invalid email or password.',
          email,
        });
      }

      await auditService.recordEvent({
        actorId: user.id,
        action: 'login',
      });
      await establishSession(req, user);
      return res.redirect('/');
    } catch (err) {
      return next(err);
    }
  });

  router.post('/logout', verifyCsrf, (req, res, next) => {
    req.session.destroy((err) => {
      if (err) {
        return next(err);
      }
      const { maxAge, ...clearCookieOptions } = getCookieOptions();
      res.clearCookie(SESSION_COOKIE_NAME, clearCookieOptions);
      return res.redirect('/login');
    });
  });

  return router;
}

module.exports = {
  createAuthRouter,
};
