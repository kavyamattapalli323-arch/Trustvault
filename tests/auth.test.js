'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const session = require('express-session');

function setupEnv(nodeEnv = 'test') {
  process.env.NODE_ENV = nodeEnv;
  process.env.DATABASE_URL = 'postgres://postgres:postgres@localhost:5432/trustvault';
  process.env.SESSION_SECRET = 'test-session-secret-with-at-least-32-chars';
}

function clearSrcCache() {
  const srcRoot = path.resolve(__dirname, '../src');
  for (const key of Object.keys(require.cache)) {
    if (key.startsWith(srcRoot)) {
      delete require.cache[key];
    }
  }
}

/**
 * Minimal in-memory fake DB adapter implementing only the parameterized queries
 * used by usersService so Step 2 tests can verify SQL params, bcrypt, and role locks
 * even before a live Postgres server is attached.
 */
function createInMemoryUsersDb() {
  const rows = [];
  let nextId = 1;
  const queryLog = [];

  return {
    rows,
    queryLog,
    async query(sql, params = []) {
      queryLog.push({ sql, params });
      if (sql.includes('INSERT INTO users')) {
        const [email, passwordHash] = params;
        if (rows.some((r) => r.email === email)) {
          const err = new Error('duplicate key value violates unique constraint');
          err.code = '23505';
          throw err;
        }
        const user = {
          id: String(nextId++),
          email,
          password_hash: passwordHash,
          role: 'user',
          created_at: new Date(),
        };
        rows.push(user);
        return { rows: [{ id: user.id, email: user.email, role: user.role, created_at: user.created_at }] };
      }
      if (sql.includes('SELECT id, email, password_hash, role FROM users WHERE email = $1')) {
        const [email] = params;
        const found = rows.find((r) => r.email === email);
        return { rows: found ? [found] : [] };
      }
      throw new Error(`Unexpected SQL in users test DB: ${sql}`);
    },
  };
}

function createInMemoryAuditDb() {
  const rows = [];
  let nextId = 1;
  let locked = false;

  const client = {
    async query(sql, params = []) {
      if (sql.startsWith('LOCK TABLE audit_log IN EXCLUSIVE MODE')) {
        locked = true;
        return { rows: [] };
      }
      if (sql.includes('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1')) {
        const last = rows[rows.length - 1];
        return { rows: last ? [{ hash: last.hash }] : [] };
      }
      if (sql.includes('INSERT INTO audit_log')) {
        const [actorId, action, documentId, createdAtIso, prevHash, hash] = params;
        const row = {
          id: String(nextId++),
          actor_id: String(actorId),
          action,
          document_id: documentId === null ? null : String(documentId),
          created_at: new Date(createdAtIso),
          prev_hash: prevHash,
          hash,
        };
        rows.push(row);
        return { rows: [row] };
      }
      if (sql.includes('FROM audit_log') && sql.includes('ORDER BY id ASC')) {
        return { rows: rows.map((r) => ({ ...r })) };
      }
      throw new Error(`Unexpected SQL in audit test DB: ${sql}`);
    },
  };

  return {
    rows,
    wasLocked: () => locked,
    query: client.query,
    async withTransaction(fn) {
      return fn(client);
    },
  };
}

function extractCookie(res) {
  const setCookie = res.headers.get('set-cookie');
  if (!setCookie) return null;
  return setCookie.split(';')[0];
}

function extractCsrf(html) {
  const match = html.match(/name="_csrf"\s+value="([a-f0-9]+)"/i);
  return match ? match[1] : null;
}

async function startTestServer(options = {}) {
  setupEnv(options.nodeEnv || 'test');
  clearSrcCache();

  const { createApp } = require('../src/app');
  const { createUsersService } = require('../src/services/users');
  const { createAuditService } = require('../src/services/audit');
  const { createLoginRateLimiter } = require('../src/middleware/auth');

  const db = createInMemoryUsersDb();
  const auditDb = createInMemoryAuditDb();
  const usersService = createUsersService(db);
  const auditService = createAuditService(auditDb);
  const sessionStore = new session.MemoryStore();
  const loginLimiter = createLoginRateLimiter({
    windowMs: 60_000,
    limit: options.loginLimit || 10,
  });

  const app = createApp({ sessionStore, usersService, auditService, loginLimiter });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    db,
    auditDb,
    sessionStore,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test('signup hashes password with bcrypt, ignores admin role, sets HttpOnly cookie, and prevents CSRF', async () => {
  const ctx = await startTestServer();

  try {
    // 1. POST /signup without CSRF must be blocked (403)
    const noCsrfRes = await fetch(`${ctx.baseUrl}/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        email: 'alice@example.com',
        password: 'StrongPassword!123',
        role: 'admin',
      }),
    });
    assert.equal(noCsrfRes.status, 403);

    // 2. GET /signup gives session cookie + CSRF token
    const getSignup = await fetch(`${ctx.baseUrl}/signup`);
    assert.equal(getSignup.status, 200);
    const initialCookie = extractCookie(getSignup);
    assert.ok(initialCookie && initialCookie.startsWith('trustvault.sid='));
    const setCookieHeader = getSignup.headers.get('set-cookie');
    assert.match(setCookieHeader, /HttpOnly/i);
    assert.match(setCookieHeader, /SameSite=Lax/i);

    const csrfToken = extractCsrf(await getSignup.text());
    assert.ok(csrfToken);

    // 3. Submit signup attempting role=admin -> must still create role='user'
    const postSignup = await fetch(`${ctx.baseUrl}/signup`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: initialCookie,
      },
      body: new URLSearchParams({
        _csrf: csrfToken,
        email: 'Alice@Example.com',
        password: 'StrongPassword!123',
        role: 'admin',
      }),
    });
    assert.equal(postSignup.status, 302);
    assert.equal(postSignup.headers.get('location'), '/');

    // Session must be regenerated on signup
    const authedCookie = extractCookie(postSignup);
    assert.ok(authedCookie && authedCookie !== initialCookie);

    // Stored user has bcrypt hash and role='user'
    assert.equal(ctx.db.rows.length, 1);
    assert.equal(ctx.db.rows[0].email, 'alice@example.com');
    assert.equal(ctx.db.rows[0].role, 'user');
    assert.match(ctx.db.rows[0].password_hash, /^\$2[aby]\$12\$/);

    // Home page shows signed-in user
    const homeRes = await fetch(`${ctx.baseUrl}/`, {
      headers: { Cookie: authedCookie },
    });
    const homeHtml = await homeRes.text();
    assert.match(homeHtml, /alice@example\.com/);
    assert.match(homeHtml, /role:\s*<code>user<\/code>/);
  } finally {
    await ctx.close();
  }
});

test('login verifies bcrypt password, rotates session, supports logout, and enforces rate limit', async () => {
  const ctx = await startTestServer({ loginLimit: 3 });

  try {
    // Seed user via GET/POST signup
    const sGet = await fetch(`${ctx.baseUrl}/signup`);
    const sCookie = extractCookie(sGet);
    const sCsrf = extractCsrf(await sGet.text());

    const sPost = await fetch(`${ctx.baseUrl}/signup`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: sCookie,
      },
      body: new URLSearchParams({
        _csrf: sCsrf,
        email: 'bob@example.com',
        password: 'CorrectHorseBattery1',
      }),
    });
    const sessionCookie = extractCookie(sPost);

    // Logout requires valid CSRF and destroys session
    const homeForCsrf = await fetch(`${ctx.baseUrl}/`, {
      headers: { Cookie: sessionCookie },
    });
    const logoutCsrf = extractCsrf(await homeForCsrf.text());

    const badLogout = await fetch(`${ctx.baseUrl}/logout`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: sessionCookie,
      },
      body: new URLSearchParams({ _csrf: 'wrong-token' }),
    });
    assert.equal(badLogout.status, 403);

    const goodLogout = await fetch(`${ctx.baseUrl}/logout`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: sessionCookie,
      },
      body: new URLSearchParams({ _csrf: logoutCsrf }),
    });
    assert.equal(goodLogout.status, 302);
    assert.equal(goodLogout.headers.get('location'), '/login');

    // Old session cookie is no longer authenticated
    const afterLogoutHome = await fetch(`${ctx.baseUrl}/`, {
      headers: { Cookie: sessionCookie },
    });
    assert.doesNotMatch(await afterLogoutHome.text(), /bob@example\.com/);

    // Get login page CSRF
    const lGet = await fetch(`${ctx.baseUrl}/login`);
    const lCookie = extractCookie(lGet);
    const lCsrf = extractCsrf(await lGet.text());

    // Wrong password attempt 1 -> 401
    const fail1 = await fetch(`${ctx.baseUrl}/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: lCookie,
      },
      body: new URLSearchParams({
        _csrf: lCsrf,
        email: 'bob@example.com',
        password: 'WrongPassword123',
      }),
    });
    assert.equal(fail1.status, 401);
    assert.match(await fail1.text(), /Invalid email or password/);

    // Wrong password attempt 2 -> 401
    const fail2 = await fetch(`${ctx.baseUrl}/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: lCookie,
      },
      body: new URLSearchParams({
        _csrf: lCsrf,
        email: 'bob@example.com',
        password: 'WrongPassword123',
      }),
    });
    assert.equal(fail2.status, 401);

    // Valid password attempt 3 -> 302 redirect home
    const success = await fetch(`${ctx.baseUrl}/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: lCookie,
      },
      body: new URLSearchParams({
        _csrf: lCsrf,
        email: 'bob@example.com',
        password: 'CorrectHorseBattery1',
      }),
    });
    assert.equal(success.status, 302);
    const loggedInCookie = extractCookie(success);
    assert.ok(loggedInCookie && loggedInCookie !== lCookie);

    // Exactly one login audit entry was recorded (failed attempts and signup logged 0 login events)
    assert.equal(ctx.auditDb.rows.length, 1);
    assert.equal(ctx.auditDb.rows[0].action, 'login');
    assert.equal(ctx.auditDb.rows[0].actor_id, '1');
    assert.equal(ctx.auditDb.rows[0].document_id, null);

    // Reloading home page while logged in does not log another login event
    await fetch(`${ctx.baseUrl}/`, { headers: { Cookie: loggedInCookie } });
    assert.equal(ctx.auditDb.rows.length, 1);

    // Attempt 4 exceeds loginLimit=3 -> 429 rate limited
    const lGet2 = await fetch(`${ctx.baseUrl}/login`);
    const lCookie2 = extractCookie(lGet2);
    const lCsrf2 = extractCsrf(await lGet2.text());
    const rateLimited = await fetch(`${ctx.baseUrl}/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: lCookie2,
      },
      body: new URLSearchParams({
        _csrf: lCsrf2,
        email: 'bob@example.com',
        password: 'CorrectHorseBattery1',
      }),
    });
    assert.equal(rateLimited.status, 429);
    assert.match(await rateLimited.text(), /Too many login attempts/);
  } finally {
    await ctx.close();
  }
});

test('production mode sets Secure cookie attribute', () => {
  setupEnv('production');
  clearSrcCache();
  const { getCookieOptions } = require('../src/middleware/session');
  const opts = getCookieOptions();
  assert.equal(opts.httpOnly, true);
  assert.equal(opts.sameSite, 'lax');
  assert.equal(opts.secure, true);
});
