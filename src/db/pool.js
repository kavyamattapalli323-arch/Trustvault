'use strict';

const { Pool } = require('pg');
const env = require('../config/env');

function buildPoolConfig() {
  const config = {
    connectionString: env.databaseUrl,
  };

  if (env.databaseSsl) {
    config.ssl = {
      rejectUnauthorized: env.databaseSslRejectUnauthorized,
    };
  }

  return config;
}

const pool = new Pool(buildPoolConfig());

/**
 * Run a single parameterized SQL query against the pool.
 * @param {string} text
 * @param {unknown[]} [params]
 */
function query(text, params = []) {
  return pool.query(text, params);
}

/**
 * Execute a callback inside a PostgreSQL transaction.
 * Automatically commits on success or rolls back on error.
 * @template T
 * @param {(client: import('pg').PoolClient) => Promise<T>} fn
 * @returns {Promise<T>}
 */
async function withTransaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

module.exports = {
  buildPoolConfig,
  pool,
  query,
  withTransaction,
};
