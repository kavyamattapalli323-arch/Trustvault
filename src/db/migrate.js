'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { pool } = require('./pool');
const { logError } = require('../config/logger');

const MIGRATIONS_DIR = path.resolve(__dirname, '../../migrations');
const MIGRATION_LOCK_KEY = 724910382;

async function ensureMigrationsTable(client) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      filename TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

/**
 * Run pending SQL migrations safely inside a PostgreSQL advisory lock so
 * concurrent deployment processes never race or re-apply migrations.
 * Never resets or drops existing production data.
 */
async function runMigrations(dbPool = pool, migrationsDir = MIGRATIONS_DIR) {
  if (!fs.existsSync(migrationsDir)) {
    console.log('No migrations directory found.');
    return [];
  }

  const files = fs
    .readdirSync(migrationsDir)
    .filter((file) => file.endsWith('.sql'))
    .sort();

  const client = await dbPool.connect();
  const appliedNow = [];
  let lockAcquired = false;

  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK_KEY]);
    lockAcquired = true;

    await ensureMigrationsTable(client);

    const { rows } = await client.query('SELECT filename FROM schema_migrations');
    const applied = new Set(rows.map((row) => row.filename));

    for (const file of files) {
      if (applied.has(file)) {
        continue;
      }

      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query(
          'INSERT INTO schema_migrations (filename) VALUES ($1)',
          [file]
        );
        await client.query('COMMIT');
        appliedNow.push(file);
        console.log(`Applied migration: ${file}`);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      }
    }

    return appliedNow;
  } finally {
    if (lockAcquired) {
      try {
        await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_LOCK_KEY]);
      } catch (unlockErr) {
        logError('migrate-unlock', unlockErr);
      }
    }
    client.release();
  }
}

if (require.main === module) {
  runMigrations()
    .then(async (applied) => {
      console.log(`Migrations complete (${applied.length} newly applied).`);
      await pool.end();
    })
    .catch(async (err) => {
      logError('migrate', err);
      await pool.end();
      process.exit(1);
    });
}

module.exports = {
  MIGRATION_LOCK_KEY,
  runMigrations,
};
