'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');

const pgUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;
if (!pgUrl) {
  throw new Error(
    'Set TEST_DATABASE_URL or DATABASE_URL to a PostgreSQL database before running tests/postgres.attack.test.js'
  );
}

process.env.DATABASE_URL = pgUrl;
process.env.SESSION_SECRET =
  process.env.SESSION_SECRET || 'pg-integration-test-secret-at-least-32-chars';
process.env.NODE_ENV = 'test';

const { pool } = require('../src/db/pool');
const { runMigrations } = require('../src/db/migrate');
const { verifyAuditLog } = require('../scripts/verify-audit');

function extractCookie(res) {
  const setCookie = res.headers.get('set-cookie');
  return setCookie ? setCookie.split(';')[0] : null;
}

function extractCsrf(html) {
  const match = html.match(/name="_csrf"\s+value="([a-f0-9]+)"/i);
  return match ? match[1] : null;
}

async function signup(baseUrl, email, password = 'StrongPassword!123') {
  const getRes = await fetch(`${baseUrl}/signup`);
  const cookie = extractCookie(getRes);
  const csrf = extractCsrf(await getRes.text());

  const postRes = await fetch(`${baseUrl}/signup`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Cookie: cookie,
    },
    body: new URLSearchParams({ _csrf: csrf, email, password }),
  });
  assert.equal(postRes.status, 302);
  return extractCookie(postRes);
}

async function getCsrf(baseUrl, routePath, cookie) {
  const res = await fetch(`${baseUrl}${routePath}`, {
    headers: { Cookie: cookie },
  });
  assert.equal(res.status, 200);
  return extractCsrf(await res.text());
}

test('Live PostgreSQL integration: all 6 attack scenarios and audit_log immutability triggers', async () => {
  await runMigrations();

  // Clean non-audit tables if re-running on a dedicated test DB; note audit_log cannot be truncated!
  await pool.query('DELETE FROM document_shares');
  await pool.query('DELETE FROM "session"');

  const app = require('../src/app');
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const suffix = Date.now();
  const ownerEmail = `owner-${suffix}@example.com`;
  const viewerEmail = `viewer-${suffix}@example.com`;
  const guestEmail = `guest-${suffix}@example.com`;
  const attackerEmail = `attacker-${suffix}@example.com`;

  try {
    const ownerCookie = await signup(baseUrl, ownerEmail);
    const viewerCookie = await signup(baseUrl, viewerEmail);
    const guestCookie = await signup(baseUrl, guestEmail);
    const attackerCookie = await signup(baseUrl, attackerEmail);

    // Upload document
    const upCsrf = await getCsrf(baseUrl, '/documents', ownerCookie);
    const form = new FormData();
    form.append('_csrf', upCsrf);
    form.append(
      'document',
      new Blob([Buffer.from('%PDF-1.7\nLivePostgresTest')], { type: 'application/pdf' }),
      'pg-secret.pdf'
    );
    const upRes = await fetch(`${baseUrl}/documents/upload`, {
      method: 'POST',
      redirect: 'manual',
      headers: { Cookie: ownerCookie },
      body: form,
    });
    assert.equal(upRes.status, 302);

    const docRes = await pool.query(
      'SELECT id FROM documents WHERE original_filename = $1 ORDER BY id DESC LIMIT 1',
      ['pg-secret.pdf']
    );
    const docId = String(docRes.rows[0].id);

    const guestRow = await pool.query('SELECT id FROM users WHERE email = $1', [guestEmail]);
    const guestId = String(guestRow.rows[0].id);

    // 1. IDOR: outsider gets 404
    for (const endpoint of ['view', 'download', 'manage', 'logs']) {
      const r = await fetch(`${baseUrl}/documents/${docId}/${endpoint}`, {
        headers: { Cookie: attackerCookie },
      });
      assert.equal(r.status, 404);
    }

    // 2. Viewer download attack
    const manageCsrf = await getCsrf(baseUrl, `/documents/${docId}/manage`, ownerCookie);
    await fetch(`${baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: ownerCookie },
      body: new URLSearchParams({ _csrf: manageCsrf, email: viewerEmail, permission: 'view' }),
    });
    assert.equal(
      (await fetch(`${baseUrl}/documents/${docId}/view`, { headers: { Cookie: viewerCookie } })).status,
      200
    );
    assert.equal(
      (await fetch(`${baseUrl}/documents/${docId}/download`, { headers: { Cookie: viewerCookie } })).status,
      404
    );

    // 3 & 4. Non-owner share and revoke attacks
    const attackerCsrf = await getCsrf(baseUrl, '/documents', attackerCookie);
    assert.equal(
      (
        await fetch(`${baseUrl}/documents/${docId}/share`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: attackerCookie },
          body: new URLSearchParams({
            _csrf: attackerCsrf,
            email: attackerEmail,
            permission: 'download',
          }),
        })
      ).status,
      404
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/documents/${docId}/revoke`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: attackerCookie },
          body: new URLSearchParams({ _csrf: attackerCsrf, userId: guestId }),
        })
      ).status,
      404
    );

    // 5. Revoked link attack
    await fetch(`${baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: ownerCookie },
      body: new URLSearchParams({ _csrf: manageCsrf, email: guestEmail, permission: 'download' }),
    });
    assert.equal(
      (await fetch(`${baseUrl}/documents/${docId}/download`, { headers: { Cookie: guestCookie } })).status,
      200
    );

    await fetch(`${baseUrl}/documents/${docId}/revoke`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: ownerCookie },
      body: new URLSearchParams({ _csrf: manageCsrf, userId: guestId }),
    });
    assert.equal(
      (await fetch(`${baseUrl}/documents/${docId}/view`, { headers: { Cookie: guestCookie } })).status,
      404
    );
    assert.equal(
      (await fetch(`${baseUrl}/documents/${docId}/download`, { headers: { Cookie: guestCookie } })).status,
      404
    );

    // 6. Real Postgres trigger prevents UPDATE, DELETE, TRUNCATE on audit_log
    await assert.rejects(
      () => pool.query("UPDATE audit_log SET action = 'tampered' WHERE id = (SELECT MIN(id) FROM audit_log)"),
      /audit_log is append-only/
    );
    await assert.rejects(
      () => pool.query('DELETE FROM audit_log WHERE id = (SELECT MIN(id) FROM audit_log)'),
      /audit_log is append-only/
    );
    await assert.rejects(
      () => pool.query('TRUNCATE TABLE audit_log'),
      /audit_log is append-only/
    );

    const verify = await verifyAuditLog(pool);
    assert.equal(verify.valid, true);
    assert.ok(verify.checked >= 4);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await pool.end();
  }
});
