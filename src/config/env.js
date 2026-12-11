'use strict';

const dotenv = require('dotenv');

dotenv.config();

function requireEnv(name) {
  const value = process.env[name];
  if (!value || !value.trim()) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value.trim();
}

const nodeEnv = (process.env.NODE_ENV || 'development').trim();
const portRaw = process.env.PORT || '3000';
const port = Number.parseInt(portRaw, 10);

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error(`Invalid PORT environment variable: ${portRaw}`);
}

const databaseUrl = requireEnv('DATABASE_URL');
const sessionSecret = requireEnv('SESSION_SECRET');

if (sessionSecret.length < 32) {
  throw new Error('SESSION_SECRET must be at least 32 characters long');
}

module.exports = {
  nodeEnv,
  isProduction: nodeEnv === 'production',
  port,
  databaseUrl,
  sessionSecret,
};
