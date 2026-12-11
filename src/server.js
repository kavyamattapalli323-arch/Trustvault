'use strict';

const env = require('./config/env');
const { logError } = require('./config/logger');
const app = require('./app');
const { pool } = require('./db/pool');

const server = app.listen(env.port, '0.0.0.0', () => {
  console.log(`TrustVault listening on port ${env.port} (${env.nodeEnv})`);
});

async function shutdown(signal) {
  console.log(`Received ${signal}, shutting down...`);
  server.close(async () => {
    try {
      await pool.end();
    } catch (err) {
      logError('shutdown', err);
    }
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
