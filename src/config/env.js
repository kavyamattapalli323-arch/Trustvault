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

function parseBooleanEnv(name, defaultValue) {
  const raw = process.env[name];
  if (raw === undefined || !raw.trim()) {
    return defaultValue;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1') return true;
  if (normalized === 'false' || normalized === '0') return false;
  throw new Error(`Invalid boolean environment variable ${name}: ${raw}`);
}

function parseTrustProxy(raw, isProduction) {
  if (raw === undefined || !raw.trim()) {
    return isProduction ? 1 : 0;
  }
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  const hops = Number.parseInt(trimmed, 10);
  if (!Number.isInteger(hops) || hops < 0) {
    throw new Error(`Invalid TRUST_PROXY environment variable: ${raw}`);
  }
  return hops;
}

const nodeEnv = (process.env.NODE_ENV || 'development').trim();
const isProduction = nodeEnv === 'production';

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

const databaseSsl = parseBooleanEnv('DATABASE_SSL', isProduction);
const databaseSslRejectUnauthorized = parseBooleanEnv(
  'DATABASE_SSL_REJECT_UNAUTHORIZED',
  !isProduction
);
const trustProxy = parseTrustProxy(process.env.TRUST_PROXY, isProduction);

module.exports = {
  nodeEnv,
  isProduction,
  port,
  databaseUrl,
  databaseSsl,
  databaseSslRejectUnauthorized,
  trustProxy,
  sessionSecret,
};
