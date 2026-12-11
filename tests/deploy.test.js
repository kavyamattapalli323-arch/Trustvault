'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const session = require('express-session');

function clearSrcCache() {
  const srcRoot = path.resolve(__dirname, '../src');
  for (const key of Object.keys(require.cache)) {
    if (key.startsWith(srcRoot)) {
      delete require.cache[key];
    }
  }
}

function withProductionEnv(fn) {
  const backup = {
    NODE_ENV: process.env.NODE_ENV,
    DATABASE_URL: process.env.DATABASE_URL,
    SESSION_SECRET: process.env.SESSION_SECRET,
    DATABASE_SSL: process.env.DATABASE_SSL,
    DATABASE_SSL_REJECT_UNAUTHORIZED: process.env.DATABASE_SSL_REJECT_UNAUTHORIZED,
    TRUST_PROXY: process.env.TRUST_PROXY,
  };

  process.env.NODE_ENV = 'production';
  process.env.DATABASE_URL = 'postgres://user:supersecretpass@db.render.internal:5432/trustvault';
  process.env.SESSION_SECRET = 'production-secret-key-at-least-32-characters-long';
  delete process.env.DATABASE_SSL;
  delete process.env.DATABASE_SSL_REJECT_UNAUTHORIZED;
  delete process.env.TRUST_PROXY;
  clearSrcCache();

  return Promise.resolve()
    .then(fn)
    .finally(() => {
      clearSrcCache();
      for (const [k, v] of Object.entries(backup)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    });
}

test('production config enables Postgres SSL, trust proxy, and Secure cookies', async () => {
  await withProductionEnv(() => {
    const env = require('../src/config/env');
    const { buildPoolConfig } = require('../src/db/pool');
    const { getCookieOptions } = require('../src/middleware/session');

    assert.equal(env.isProduction, true);
    assert.equal(env.databaseSsl, true);
    assert.equal(env.databaseSslRejectUnauthorized, false);
    assert.equal(env.trustProxy, 1);

    const poolConfig = buildPoolConfig();
    assert.deepEqual(poolConfig.ssl, { rejectUnauthorized: false });

    const cookieOpts = getCookieOptions();
    assert.equal(cookieOpts.httpOnly, true);
    assert.equal(cookieOpts.sameSite, 'lax');
    assert.equal(cookieOpts.secure, true);
  });
});

test('GET /health checks DB without creating sessions and hides internal errors on failure', async () => {
  await withProductionEnv(async () => {
    const { createApp } = require('../src/app');
    const sessionStore = new session.MemoryStore();
    let shouldFailHealth = false;

    const app = createApp({
      sessionStore,
      db: {
        async query() {
          if (shouldFailHealth) {
            throw new Error(
              'connect ECONNREFUSED postgres://user:supersecretpass@db.render.internal:5432/trustvault'
            );
          }
          return { rows: [{ '?column?': 1 }] };
        },
      },
    });

    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    try {
      const okRes = await fetch(`http://127.0.0.1:${port}/health`);
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers.get('cache-control'), 'no-store');
      assert.equal(okRes.headers.get('set-cookie'), null);
      assert.deepEqual(await okRes.json(), { status: 'ok' });

      // Confirm /health did not insert any session rows
      const sessionCount = await new Promise((resolve, reject) => {
        sessionStore.length((err, len) => (err ? reject(err) : resolve(len)));
      });
      assert.equal(sessionCount, 0);

      shouldFailHealth = true;
      const failRes = await fetch(`http://127.0.0.1:${port}/health`);
      assert.equal(failRes.status, 503);
      const bodyText = await failRes.text();
      assert.equal(bodyText, '{"status":"error"}');
      assert.doesNotMatch(bodyText, /supersecretpass|ECONNREFUSED|postgres:/);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

test('production error pages hide stack traces, SQL errors, file paths, and secrets, and logs redact secrets', async () => {
  await withProductionEnv(async () => {
    const { createApp } = require('../src/app');
    const { redactSensitiveText } = require('../src/config/logger');

    const redacted = redactSensitiveText(
      'Failed connecting to postgres://admin:TopSecret123@pg.internal:5432/app with trustvault.sid=abc123'
    );
    assert.doesNotMatch(redacted, /TopSecret123/);
    assert.doesNotMatch(redacted, /abc123/);
    assert.match(redacted, /\[REDACTED_DATABASE_URL\]/);

    const app = createApp({
      sessionStore: new session.MemoryStore(),
      usersService: {
        async createUser() {
          throw new Error('Unhandled SQL syntax error at C:\\app\\src\\db.js postgres://u:p@h/db');
        },
        async authenticateUser() {
          throw new Error('SQLSTATE 42P01 relation users missing at /opt/render/project/src');
        },
      },
    });

    // Trigger an unhandled 500 error via POST /login with a valid CSRF token
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    try {
      const loginGet = await fetch(`http://127.0.0.1:${port}/login`, {
        headers: { 'X-Forwarded-Proto': 'https' },
      });
      const setCookie = loginGet.headers.get('set-cookie');
      assert.match(setCookie, /Secure/i);
      const cookie = setCookie.split(';')[0];
      const html = await loginGet.text();
      const csrf = html.match(/name="_csrf"\s+value="([a-f0-9]+)"/i)[1];

      const errRes = await fetch(`http://127.0.0.1:${port}/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Forwarded-Proto': 'https',
          Cookie: cookie,
        },
        body: new URLSearchParams({
          _csrf: csrf,
          email: 'user@example.com',
          password: 'Password1234',
        }),
      });

      assert.equal(errRes.status, 500);
      assert.equal(errRes.headers.get('cache-control'), 'no-store');
      const errHtml = await errRes.text();
      assert.match(errHtml, /An unexpected error occurred/);
      assert.doesNotMatch(errHtml, /SQLSTATE|users missing|\/opt\/render|stack|Error:/i);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

test('runMigrations uses advisory lock, skips already-applied migrations, and never drops data', async () => {
  await withProductionEnv(async () => {
    const { MIGRATION_LOCK_KEY, runMigrations } = require('../src/db/migrate');

    const executed = [];
    const appliedRows = [{ filename: '001_users_sessions.sql' }];
    let released = false;

    const fakePool = {
      async connect() {
        return {
          async query(sql, params = []) {
            executed.push({ sql: sql.trim(), params });
            if (sql.includes('SELECT filename FROM schema_migrations')) {
              return { rows: appliedRows.slice() };
            }
            if (sql.includes('INSERT INTO schema_migrations')) {
              appliedRows.push({ filename: params[0] });
            }
            return { rows: [] };
          },
          release() {
            released = true;
          },
        };
      },
    };

    const newlyApplied = await runMigrations(fakePool);
    assert.equal(released, true);
    assert.deepEqual(newlyApplied, [
      '002_audit_log.sql',
      '003_documents.sql',
      '004_sharing_and_soft_delete.sql',
    ]);
    assert.equal(executed[0].sql, 'SELECT pg_advisory_lock($1)');
    assert.deepEqual(executed[0].params, [MIGRATION_LOCK_KEY]);
    assert.equal(executed[executed.length - 1].sql, 'SELECT pg_advisory_unlock($1)');
    assert.deepEqual(executed[executed.length - 1].params, [MIGRATION_LOCK_KEY]);

    // Second run skips all already-applied migrations
    const secondRun = await runMigrations(fakePool);
    assert.deepEqual(secondRun, []);

    // Confirm no migration SQL file drops tables or wipes data
    const migrationsDir = path.resolve(__dirname, '../migrations');
    for (const file of fs.readdirSync(migrationsDir).filter((f) => f.endsWith('.sql'))) {
      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      assert.doesNotMatch(sql, /\bDROP\s+TABLE\b/i, `${file} must not drop tables`);
      assert.doesNotMatch(sql, /^\s*(DELETE|TRUNCATE)\s+/im, `${file} must not delete or truncate data`);
    }
  });
});
