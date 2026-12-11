'use strict';

const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const env = require('./config/env');
const { logError } = require('./config/logger');
const db = require('./db/pool');
const { createSessionMiddleware } = require('./middleware/session');
const { ensureCsrfToken, verifyCsrf } = require('./middleware/csrf');
const { attachCurrentUser } = require('./middleware/auth');
const { createAuthRouter } = require('./routes/auth');
const { createDocumentsRouter } = require('./routes/documents');

function createApp(options = {}) {
  const app = express();
  const healthDb = options.db || db;

  app.disable('x-powered-by');
  if (env.trustProxy) {
    app.set('trust proxy', env.trustProxy);
  }

  app.use(helmet());
  app.use(express.urlencoded({ extended: false }));

  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));

  // Health check runs before session/CSRF middleware so probes do not create session rows.
  app.get('/health', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      await healthDb.query('SELECT 1');
      return res.status(200).json({ status: 'ok' });
    } catch (err) {
      logError('healthcheck', err);
      return res.status(503).json({ status: 'error' });
    }
  });

  app.use(createSessionMiddleware(options.sessionStore));
  app.use(ensureCsrfToken);
  app.use(attachCurrentUser);

  app.get('/', (req, res) => {
    res.render('home', { title: 'TrustVault' });
  });

  app.use(
    createAuthRouter({
      usersService: options.usersService,
      auditService: options.auditService,
      loginLimiter: options.loginLimiter,
    })
  );

  app.use(
    createDocumentsRouter({
      auditService: options.auditService,
      permissionsService: options.permissionsService,
      documentsService: options.documentsService,
    })
  );

  app.use(verifyCsrf);

  app.use((req, res) => {
    res.set('Cache-Control', 'no-store');
    res.status(404).render('error', {
      title: 'Not Found',
      status: 404,
      message: 'The requested page could not be found.',
    });
  });

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    logError('http-error', err);
    const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 600
      ? err.status
      : 500;
    const safeMessage =
      env.isProduction || status >= 500
        ? 'An unexpected error occurred. Please try again later.'
        : err.message || 'An unexpected error occurred.';

    res.set('Cache-Control', 'no-store');
    res.status(status).render('error', {
      title: status === 404 ? 'Not Found' : 'Error',
      status,
      message: safeMessage,
    });
  });

  return app;
}

const app = createApp();
app.createApp = createApp;

module.exports = app;
