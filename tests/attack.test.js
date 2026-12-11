'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const session = require('express-session');

function setupEnv() {
  process.env.NODE_ENV = 'test';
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
 * In-memory PostgreSQL-semantics test adapter that enforces the same
 * append-only audit_log mutation blocks (UPDATE, DELETE, TRUNCATE) as migration 002
 * and transaction rollback behavior.
 */
function createSecurityTestDb() {
  const state = {
    users: [],
    documents: [],
    shares: [],
    auditLogs: [],
    nextUserId: 1,
    nextDocId: 1,
    nextShareId: 1,
    nextAuditId: 1,
  };

  async function executeQuery(sql, params = []) {
    const normalized = sql.trim().toUpperCase();

    if (
      /^(UPDATE|DELETE|TRUNCATE)\b/.test(normalized) &&
      /\bAUDIT_LOG\b/.test(normalized)
    ) {
      const op = normalized.split(/\s+/)[0];
      throw new Error(`audit_log is append-only: ${op} is forbidden`);
    }

    if (sql.startsWith('LOCK TABLE audit_log IN EXCLUSIVE MODE')) {
      return { rows: [] };
    }
    if (sql.includes('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1')) {
      const last = state.auditLogs[state.auditLogs.length - 1];
      return { rows: last ? [{ hash: last.hash }] : [] };
    }
    if (sql.includes('INSERT INTO audit_log')) {
      const [actorId, action, documentId, createdAtIso, prevHash, hash] = params;
      const row = {
        id: String(state.nextAuditId++),
        actor_id: String(actorId),
        action,
        document_id: documentId === null ? null : String(documentId),
        created_at: new Date(createdAtIso),
        prev_hash: prevHash,
        hash,
      };
      state.auditLogs.push(row);
      return { rows: [row] };
    }
    if (sql.includes('FROM audit_log') && sql.includes('ORDER BY id ASC')) {
      return { rows: state.auditLogs.map((r) => ({ ...r })) };
    }
    if (sql.includes('FROM audit_log a') && sql.includes('WHERE a.document_id = $1')) {
      const rows = state.auditLogs
        .filter((a) => a.document_id === String(params[0]))
        .slice()
        .reverse()
        .map((a) => {
          const actor = state.users.find((u) => u.id === a.actor_id);
          return { ...a, actor_email: actor ? actor.email : 'unknown' };
        });
      return { rows };
    }
    if (sql.includes('INSERT INTO users')) {
      const [email, passwordHash] = params;
      const user = {
        id: String(state.nextUserId++),
        email,
        password_hash: passwordHash,
        role: 'user',
        created_at: new Date(),
      };
      state.users.push(user);
      return {
        rows: [{ id: user.id, email: user.email, role: user.role, created_at: user.created_at }],
      };
    }
    if (sql.includes('SELECT id, email, password_hash, role FROM users WHERE email = $1')) {
      const found = state.users.find((u) => u.email === params[0]);
      return { rows: found ? [found] : [] };
    }
    if (sql.includes('SELECT id, email FROM users WHERE email = $1')) {
      const found = state.users.find((u) => u.email === params[0]);
      return { rows: found ? [{ id: found.id, email: found.email }] : [] };
    }
    if (sql.includes('INSERT INTO documents')) {
      const [ownerId, originalFilename, mimeType, sizeBytes, content] = params;
      const doc = {
        id: String(state.nextDocId++),
        owner_id: String(ownerId),
        original_filename: originalFilename,
        mime_type: mimeType,
        size_bytes: sizeBytes,
        content: Buffer.from(content),
        created_at: new Date(),
        deleted_at: null,
      };
      state.documents.push(doc);
      return {
        rows: [
          {
            id: doc.id,
            owner_id: doc.owner_id,
            original_filename: doc.original_filename,
            mime_type: doc.mime_type,
            size_bytes: doc.size_bytes,
            created_at: doc.created_at,
          },
        ],
      };
    }
    if (sql.includes('FROM documents') && sql.includes('WHERE owner_id = $1 AND deleted_at IS NULL')) {
      const rows = state.documents
        .filter((d) => d.owner_id === String(params[0]) && d.deleted_at === null)
        .slice()
        .reverse()
        .map(({ content, ...rest }) => rest);
      return { rows };
    }
    if (sql.includes('SELECT content FROM documents WHERE id = $1 AND deleted_at IS NULL')) {
      const doc = state.documents.find((d) => d.id === String(params[0]) && d.deleted_at === null);
      return { rows: doc ? [{ content: doc.content }] : [] };
    }
    if (
      sql.includes('SELECT id, owner_id') &&
      sql.includes('FROM documents') &&
      sql.includes('WHERE id = $1 AND deleted_at IS NULL')
    ) {
      const doc = state.documents.find((d) => d.id === String(params[0]) && d.deleted_at === null);
      if (!doc) return { rows: [] };
      const { content, ...meta } = doc;
      return { rows: [meta] };
    }
    if (sql.includes('SELECT permission') && sql.includes('FROM document_shares')) {
      const share = state.shares.find(
        (sh) =>
          sh.document_id === String(params[0]) &&
          sh.shared_with_user_id === String(params[1]) &&
          sh.revoked_at === null
      );
      return { rows: share ? [{ permission: share.permission }] : [] };
    }
    if (sql.includes('SELECT id FROM document_shares') && sql.includes('revoked_at IS NULL')) {
      const share = state.shares.find(
        (sh) =>
          sh.document_id === String(params[0]) &&
          sh.shared_with_user_id === String(params[1]) &&
          sh.revoked_at === null
      );
      return { rows: share ? [{ id: share.id }] : [] };
    }
    if (sql.includes('INSERT INTO document_shares')) {
      const [documentId, sharedWithUserId, permission, createdBy] = params;
      const share = {
        id: String(state.nextShareId++),
        document_id: String(documentId),
        shared_with_user_id: String(sharedWithUserId),
        permission,
        created_by: String(createdBy),
        created_at: new Date(),
        revoked_at: null,
      };
      state.shares.push(share);
      return { rows: [share] };
    }
    if (sql.includes('UPDATE document_shares') && sql.includes('SET permission = $1')) {
      const [permission, createdBy, shareId] = params;
      const share = state.shares.find((sh) => sh.id === String(shareId));
      if (!share) return { rows: [] };
      share.permission = permission;
      share.created_by = String(createdBy);
      share.created_at = new Date();
      return { rows: [share] };
    }
    if (
      sql.includes('UPDATE document_shares') &&
      sql.includes('SET revoked_at = NOW()') &&
      sql.includes('shared_with_user_id = $2')
    ) {
      const [documentId, targetUserId] = params;
      const share = state.shares.find(
        (sh) =>
          sh.document_id === String(documentId) &&
          sh.shared_with_user_id === String(targetUserId) &&
          sh.revoked_at === null
      );
      if (!share) return { rows: [] };
      share.revoked_at = new Date();
      return { rows: [share] };
    }
    if (sql.includes('FROM document_shares s') && sql.includes('WHERE s.shared_with_user_id = $1')) {
      const rows = state.shares
        .filter((sh) => sh.shared_with_user_id === String(params[0]) && sh.revoked_at === null)
        .map((sh) => {
          const doc = state.documents.find((d) => d.id === sh.document_id && d.deleted_at === null);
          if (!doc) return null;
          const owner = state.users.find((u) => u.id === doc.owner_id);
          return {
            id: doc.id,
            original_filename: doc.original_filename,
            mime_type: doc.mime_type,
            size_bytes: doc.size_bytes,
            created_at: doc.created_at,
            owner_email: owner ? owner.email : 'unknown',
            permission: sh.permission,
          };
        })
        .filter(Boolean)
        .reverse();
      return { rows };
    }
    if (sql.includes('FROM document_shares s') && sql.includes('WHERE s.document_id = $1')) {
      const rows = state.shares
        .filter((sh) => sh.document_id === String(params[0]) && sh.revoked_at === null)
        .map((sh) => {
          const recipient = state.users.find((u) => u.id === sh.shared_with_user_id);
          return {
            id: sh.id,
            shared_with_user_id: sh.shared_with_user_id,
            shared_with_email: recipient ? recipient.email : 'unknown',
            permission: sh.permission,
            created_at: sh.created_at,
          };
        })
        .reverse();
      return { rows };
    }

    throw new Error(`Unexpected SQL in attack test DB: ${sql}`);
  }

  return {
    state,
    query: executeQuery,
    async withTransaction(fn) {
      const snapshot = {
        users: state.users.map((u) => ({ ...u })),
        documents: state.documents.map((d) => ({ ...d })),
        shares: state.shares.map((sh) => ({ ...sh })),
        auditLogs: state.auditLogs.map((a) => ({ ...a })),
        nextUserId: state.nextUserId,
        nextDocId: state.nextDocId,
        nextShareId: state.nextShareId,
        nextAuditId: state.nextAuditId,
      };
      try {
        return await fn({ query: executeQuery });
      } catch (err) {
        state.users = snapshot.users;
        state.documents = snapshot.documents;
        state.shares = snapshot.shares;
        state.auditLogs = snapshot.auditLogs;
        state.nextUserId = snapshot.nextUserId;
        state.nextDocId = snapshot.nextDocId;
        state.nextShareId = snapshot.nextShareId;
        state.nextAuditId = snapshot.nextAuditId;
        throw err;
      }
    },
  };
}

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

async function getCsrf(baseUrl, pathName, cookie) {
  const res = await fetch(`${baseUrl}${pathName}`, {
    headers: { Cookie: cookie },
  });
  assert.equal(res.status, 200);
  return extractCsrf(await res.text());
}

async function uploadPdf(baseUrl, ownerCookie, filename = 'secret.pdf') {
  const csrf = await getCsrf(baseUrl, '/documents', ownerCookie);
  const form = new FormData();
  form.append('_csrf', csrf);
  form.append(
    'document',
    new Blob([Buffer.from('%PDF-1.7\nSensitivePayload')], { type: 'application/pdf' }),
    filename
  );
  const res = await fetch(`${baseUrl}/documents/upload`, {
    method: 'POST',
    redirect: 'manual',
    headers: { Cookie: ownerCookie },
    body: form,
  });
  assert.equal(res.status, 302);
}

async function startAttackServer() {
  setupEnv();
  clearSrcCache();

  const { createApp } = require('../src/app');
  const { createUsersService } = require('../src/services/users');
  const { createAuditService } = require('../src/services/audit');
  const { createPermissionsService } = require('../src/services/permissions');
  const { createDocumentsService } = require('../src/services/documents');

  const db = createSecurityTestDb();
  const usersService = createUsersService(db);
  const auditService = createAuditService(db);
  const permissionsService = createPermissionsService(db);
  const documentsService = createDocumentsService({ db, auditService });

  const app = createApp({
    sessionStore: new session.MemoryStore(),
    usersService,
    auditService,
    permissionsService,
    documentsService,
  });

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    db,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test('Attack 1 (IDOR / ID Guessing): outsiders get 404 on view, download, manage, and logs while owner succeeds', async () => {
  const ctx = await startAttackServer();

  try {
    const ownerCookie = await signup(ctx.baseUrl, 'owner@example.com');
    const outsiderCookie = await signup(ctx.baseUrl, 'outsider@example.com');
    await uploadPdf(ctx.baseUrl, ownerCookie, 'board-deck.pdf');
    const docId = ctx.db.state.documents[0].id;

    // Positive baseline: owner can view, download, manage, and read logs
    for (const endpoint of ['view', 'download', 'manage', 'logs']) {
      const okRes = await fetch(`${ctx.baseUrl}/documents/${docId}/${endpoint}`, {
        headers: { Cookie: ownerCookie },
      });
      assert.equal(okRes.status, 200, `owner should access /${endpoint}`);
    }

    const auditCountBeforeAttacks = ctx.db.state.auditLogs.length;

    // Authenticated outsider guesses existing ID, non-existent ID, and malformed IDs -> all 404
    for (const candidateId of [docId, '9999', '0', '-1', '1;DROP']) {
      for (const endpoint of ['view', 'download', 'manage', 'logs']) {
        const res = await fetch(`${ctx.baseUrl}/documents/${encodeURIComponent(candidateId)}/${endpoint}`, {
          headers: { Cookie: outsiderCookie },
        });
        assert.equal(
          res.status,
          404,
          `authenticated outsider must get 404 on /documents/${candidateId}/${endpoint}`
        );

        const anonRes = await fetch(
          `${ctx.baseUrl}/documents/${encodeURIComponent(candidateId)}/${endpoint}`
        );
        assert.equal(
          anonRes.status,
          404,
          `unauthenticated outsider must get 404 on /documents/${candidateId}/${endpoint}`
        );
      }
    }

    assert.equal(ctx.db.state.auditLogs.length, auditCountBeforeAttacks);
  } finally {
    await ctx.close();
  }
});

test('Attack 2 (Viewer Download Attack): view-only recipient can view (200) but cannot download (404)', async () => {
  const ctx = await startAttackServer();

  try {
    const ownerCookie = await signup(ctx.baseUrl, 'owner@example.com');
    const viewerCookie = await signup(ctx.baseUrl, 'viewer@example.com');
    await uploadPdf(ctx.baseUrl, ownerCookie, 'view-only.pdf');
    const docId = ctx.db.state.documents[0].id;

    const csrf = await getCsrf(ctx.baseUrl, `/documents/${docId}/manage`, ownerCookie);
    const shareRes = await fetch(`${ctx.baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: ownerCookie,
      },
      body: new URLSearchParams({
        _csrf: csrf,
        email: 'viewer@example.com',
        permission: 'view',
      }),
    });
    assert.equal(shareRes.status, 302);

    // Positive baseline: viewer can view
    const viewRes = await fetch(`${ctx.baseUrl}/documents/${docId}/view`, {
      headers: { Cookie: viewerCookie },
    });
    assert.equal(viewRes.status, 200);

    // Attack: viewer tries direct download link -> denied with 404, no download audit event
    const dlRes = await fetch(`${ctx.baseUrl}/documents/${docId}/download`, {
      headers: { Cookie: viewerCookie },
    });
    assert.equal(dlRes.status, 404);
    assert.equal(
      ctx.db.state.auditLogs.some((l) => l.action === 'download'),
      false
    );
  } finally {
    await ctx.close();
  }
});

test('Attack 3 (Non-owner Sharing Attack): outsider and shared recipient are denied (404) when attempting to share', async () => {
  const ctx = await startAttackServer();

  try {
    const ownerCookie = await signup(ctx.baseUrl, 'owner@example.com');
    const viewerCookie = await signup(ctx.baseUrl, 'viewer@example.com');
    const attackerCookie = await signup(ctx.baseUrl, 'attacker@example.com');
    await uploadPdf(ctx.baseUrl, ownerCookie, 'private.pdf');
    const docId = ctx.db.state.documents[0].id;

    // Positive baseline: owner shares with viewer@example.com
    const ownerCsrf = await getCsrf(ctx.baseUrl, `/documents/${docId}/manage`, ownerCookie);
    const ownerShare = await fetch(`${ctx.baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: ownerCookie,
      },
      body: new URLSearchParams({
        _csrf: ownerCsrf,
        email: 'viewer@example.com',
        permission: 'view',
      }),
    });
    assert.equal(ownerShare.status, 302);

    // Attack 3a: shared viewer tries to escalate or re-share to attacker -> 404
    const viewerCsrf = await getCsrf(ctx.baseUrl, '/documents', viewerCookie);
    const viewerShareAttack = await fetch(`${ctx.baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: viewerCookie,
      },
      body: new URLSearchParams({
        _csrf: viewerCsrf,
        email: 'attacker@example.com',
        permission: 'download',
      }),
    });
    assert.equal(viewerShareAttack.status, 404);

    // Attack 3b: total outsider tries to share document to themselves -> 404
    const attackerCsrf = await getCsrf(ctx.baseUrl, '/documents', attackerCookie);
    const outsiderShareAttack = await fetch(`${ctx.baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: attackerCookie,
      },
      body: new URLSearchParams({
        _csrf: attackerCsrf,
        email: 'attacker@example.com',
        permission: 'download',
      }),
    });
    assert.equal(outsiderShareAttack.status, 404);

    // Attacker still has zero access
    const attackerView = await fetch(`${ctx.baseUrl}/documents/${docId}/view`, {
      headers: { Cookie: attackerCookie },
    });
    assert.equal(attackerView.status, 404);
  } finally {
    await ctx.close();
  }
});

test('Attack 4 (Non-owner Revocation Attack): non-owner cannot revoke another share and victim retains access', async () => {
  const ctx = await startAttackServer();

  try {
    const ownerCookie = await signup(ctx.baseUrl, 'owner@example.com');
    const victimCookie = await signup(ctx.baseUrl, 'victim@example.com');
    const attackerCookie = await signup(ctx.baseUrl, 'attacker@example.com');
    await uploadPdf(ctx.baseUrl, ownerCookie, 'team.pdf');
    const docId = ctx.db.state.documents[0].id;
    const victimId = ctx.db.state.users.find((u) => u.email === 'victim@example.com').id;

    // Owner shares with victim
    const ownerCsrf = await getCsrf(ctx.baseUrl, `/documents/${docId}/manage`, ownerCookie);
    await fetch(`${ctx.baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: ownerCookie,
      },
      body: new URLSearchParams({
        _csrf: ownerCsrf,
        email: 'victim@example.com',
        permission: 'download',
      }),
    });

    // Attacker attempts to revoke victim's share -> 404
    const attackerCsrf = await getCsrf(ctx.baseUrl, '/documents', attackerCookie);
    const revokeAttack = await fetch(`${ctx.baseUrl}/documents/${docId}/revoke`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: attackerCookie,
      },
      body: new URLSearchParams({
        _csrf: attackerCsrf,
        userId: victimId,
      }),
    });
    assert.equal(revokeAttack.status, 404);

    // Victim's share was NOT revoked
    const victimDownload = await fetch(`${ctx.baseUrl}/documents/${docId}/download`, {
      headers: { Cookie: victimCookie },
    });
    assert.equal(victimDownload.status, 200);
    assert.equal(
      ctx.db.state.auditLogs.some((l) => l.action === 'revoke'),
      false
    );
  } finally {
    await ctx.close();
  }
});

test('Attack 5 (Revoked Link Attack): revoked user loses view and download on the very next request', async () => {
  const ctx = await startAttackServer();

  try {
    const ownerCookie = await signup(ctx.baseUrl, 'owner@example.com');
    const guestCookie = await signup(ctx.baseUrl, 'guest@example.com');
    await uploadPdf(ctx.baseUrl, ownerCookie, 'roadmap.pdf');
    const docId = ctx.db.state.documents[0].id;
    const guestId = ctx.db.state.users.find((u) => u.email === 'guest@example.com').id;

    // Owner grants download access
    const ownerCsrf = await getCsrf(ctx.baseUrl, `/documents/${docId}/manage`, ownerCookie);
    await fetch(`${ctx.baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: ownerCookie,
      },
      body: new URLSearchParams({
        _csrf: ownerCsrf,
        email: 'guest@example.com',
        permission: 'download',
      }),
    });

    const viewUrl = `${ctx.baseUrl}/documents/${docId}/view`;
    const downloadUrl = `${ctx.baseUrl}/documents/${docId}/download`;

    // Positive baseline: guest can use both links before revocation
    assert.equal((await fetch(viewUrl, { headers: { Cookie: guestCookie } })).status, 200);
    assert.equal((await fetch(downloadUrl, { headers: { Cookie: guestCookie } })).status, 200);

    // Owner revokes guest access
    const revokeRes = await fetch(`${ctx.baseUrl}/documents/${docId}/revoke`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: ownerCookie,
      },
      body: new URLSearchParams({
        _csrf: ownerCsrf,
        userId: guestId,
      }),
    });
    assert.equal(revokeRes.status, 302);

    // Very next request reusing old links -> both 404
    assert.equal((await fetch(viewUrl, { headers: { Cookie: guestCookie } })).status, 404);
    assert.equal((await fetch(downloadUrl, { headers: { Cookie: guestCookie } })).status, 404);

    // Owner still retains access
    assert.equal((await fetch(viewUrl, { headers: { Cookie: ownerCookie } })).status, 200);
  } finally {
    await ctx.close();
  }
});

test('Attack 6 (Audit Log Tampering): UPDATE, DELETE, and TRUNCATE are blocked and hash-chain verifies cleanly', async () => {
  const ctx = await startAttackServer();
  const { verifyAuditLog } = require('../scripts/verify-audit');

  try {
    const ownerCookie = await signup(ctx.baseUrl, 'owner@example.com');
    await uploadPdf(ctx.baseUrl, ownerCookie, 'ledger.pdf');
    const docId = ctx.db.state.documents[0].id;
    await fetch(`${ctx.baseUrl}/documents/${docId}/view`, {
      headers: { Cookie: ownerCookie },
    });

    // Attempt UPDATE, DELETE, and TRUNCATE on audit_log -> all must throw
    await assert.rejects(
      () => ctx.db.query("UPDATE audit_log SET action = 'tampered' WHERE id = 1"),
      /append-only: UPDATE is forbidden/
    );
    await assert.rejects(
      () => ctx.db.query('DELETE FROM audit_log WHERE id = 1'),
      /append-only: DELETE is forbidden/
    );
    await assert.rejects(
      () => ctx.db.query('TRUNCATE TABLE audit_log'),
      /append-only: TRUNCATE is forbidden/
    );

    // Verify migration SQL installs the PostgreSQL trigger for all three operations
    const migrationSql = fs.readFileSync(
      path.resolve(__dirname, '../migrations/002_audit_log.sql'),
      'utf8'
    );
    assert.match(migrationSql, /BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log/i);

    // Hash-chain verification passes via verify-audit script
    const verification = await verifyAuditLog(ctx.db);
    assert.equal(verification.valid, true);
    assert.equal(verification.checked, ctx.db.state.auditLogs.length);
    assert.ok(verification.checked >= 2);
  } finally {
    await ctx.close();
  }
});
