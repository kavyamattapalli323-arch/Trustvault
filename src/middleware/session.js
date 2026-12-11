'use strict';

const session = require('express-session');
const connectPgSimple = require('connect-pg-simple');
const env = require('../config/env');
const { pool } = require('../db/pool');

const SESSION_COOKIE_NAME = 'trustvault.sid';
const EIGHT_HOURS_MS = 8 * 60 * 60 * 1000;

function getCookieOptions() {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: env.isProduction,
    maxAge: EIGHT_HOURS_MS,
    path: '/',
  };
}

function createSessionMiddleware(customStore) {
  const PgSession = connectPgSimple(session);
  const store =
    customStore ||
    new PgSession({
      pool,
      tableName: 'session',
      createTableIfMissing: false,
    });

  return session({
    name: SESSION_COOKIE_NAME,
    store,
    secret: env.sessionSecret,
    resave: false,
    saveUninitialized: false,
    rolling: false,
    cookie: getCookieOptions(),
  });
}

module.exports = {
  SESSION_COOKIE_NAME,
  getCookieOptions,
  createSessionMiddleware,
};
