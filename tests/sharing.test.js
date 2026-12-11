'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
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

function createTransactionalTestDb() {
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

  function makeExecutor(s) {
    return {
      async query(sql, params = []) {
        if (sql.startsWith('LOCK TABLE audit_log IN EXCLUSIVE MODE')) {
          return { rows: [] };
        }
        if (sql.includes('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1')) {
          const last = s.auditLogs[s.auditLogs.length - 1];
          return { rows: last ? [{ hash: last.hash }] : [] };
        }
        if (sql.includes('INSERT INTO audit_log')) {
          const [actorId, action, documentId, createdAtIso, prevHash, hash] = params;
          const row = {
            id: String(s.nextAuditId++),
            actor_id: String(actorId),
            action,
            document_id: documentId === null ? null : String(documentId),
            created_at: new Date(createdAtIso),
            prev_hash: prevHash,
            hash,
          };
          s.auditLogs.push(row);
          return { rows: [row] };
        }
        if (sql.includes('FROM audit_log a') && sql.includes('WHERE a.document_id = $1')) {
          const rows = s.auditLogs
            .filter((a) => a.document_id === String(params[0]))
            .slice()
            .reverse()
            .map((a) => {
              const actor = s.users.find((u) => u.id === a.actor_id);
              return { ...a, actor_email: actor ? actor.email : 'unknown' };
            });
          return { rows };
        }
        if (sql.includes('INSERT INTO users')) {
          const [email, passwordHash] = params;
          const user = {
            id: String(s.nextUserId++),
            email,
            password_hash: passwordHash,
            role: 'user',
            created_at: new Date(),
          };
          s.users.push(user);
          return { rows: [{ id: user.id, email: user.email, role: user.role, created_at: user.created_at }] };
        }
        if (sql.includes('SELECT id, email, password_hash, role FROM users WHERE email = $1')) {
          const found = s.users.find((u) => u.email === params[0]);
          return { rows: found ? [found] : [] };
        }
        if (sql.includes('SELECT id, email FROM users WHERE email = $1')) {
          const found = s.users.find((u) => u.email === params[0]);
          return { rows: found ? [{ id: found.id, email: found.email }] : [] };
        }
        if (sql.includes('INSERT INTO documents')) {
          const [ownerId, originalFilename, mimeType, sizeBytes, content] = params;
          const doc = {
            id: String(s.nextDocId++),
            owner_id: String(ownerId),
            original_filename: originalFilename,
            mime_type: mimeType,
            size_bytes: sizeBytes,
            content: Buffer.from(content),
            created_at: new Date(),
            deleted_at: null,
          };
          s.documents.push(doc);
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
          const rows = s.documents
            .filter((d) => d.owner_id === String(params[0]) && d.deleted_at === null)
            .slice()
            .reverse()
            .map(({ content, ...rest }) => rest);
          return { rows };
        }
        if (sql.includes('FROM documents d') && sql.includes('WHERE d.deleted_at IS NULL')) {
          const rows = s.documents
            .filter((d) => d.deleted_at === null)
            .slice()
            .reverse()
            .map((d) => {
              const owner = s.users.find((u) => u.id === d.owner_id);
              return { ...d, owner_email: owner ? owner.email : 'unknown' };
            });
          return { rows };
        }
        if (sql.includes('SELECT content FROM documents WHERE id = $1 AND deleted_at IS NULL')) {
          const doc = s.documents.find((d) => d.id === String(params[0]) && d.deleted_at === null);
          return { rows: doc ? [{ content: doc.content }] : [] };
        }
        if (sql.includes('SELECT id, owner_id') && sql.includes('FROM documents') && sql.includes('WHERE id = $1 AND deleted_at IS NULL')) {
          const doc = s.documents.find((d) => d.id === String(params[0]) && d.deleted_at === null);
          if (!doc) return { rows: [] };
          const { content, ...meta } = doc;
          return { rows: [meta] };
        }
        if (sql.includes('UPDATE documents') && sql.includes('SET deleted_at = NOW()')) {
          const doc = s.documents.find((d) => d.id === String(params[0]) && d.deleted_at === null);
          if (!doc) return { rows: [] };
          doc.deleted_at = new Date();
          return { rows: [{ id: doc.id, deleted_at: doc.deleted_at }] };
        }
        if (sql.includes('SELECT permission') && sql.includes('FROM document_shares')) {
          const share = s.shares.find(
            (sh) =>
              sh.document_id === String(params[0]) &&
              sh.shared_with_user_id === String(params[1]) &&
              sh.revoked_at === null
          );
          return { rows: share ? [{ permission: share.permission }] : [] };
        }
        if (sql.includes('SELECT id FROM document_shares') && sql.includes('revoked_at IS NULL')) {
          const share = s.shares.find(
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
            id: String(s.nextShareId++),
            document_id: String(documentId),
            shared_with_user_id: String(sharedWithUserId),
            permission,
            created_by: String(createdBy),
            created_at: new Date(),
            revoked_at: null,
          };
          s.shares.push(share);
          return { rows: [share] };
        }
        if (sql.includes('UPDATE document_shares') && sql.includes('SET permission = $1')) {
          const [permission, createdBy, shareId] = params;
          const share = s.shares.find((sh) => sh.id === String(shareId));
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
          const share = s.shares.find(
            (sh) =>
              sh.document_id === String(documentId) &&
              sh.shared_with_user_id === String(targetUserId) &&
              sh.revoked_at === null
          );
          if (!share) return { rows: [] };
          share.revoked_at = new Date();
          return { rows: [share] };
        }
        if (
          sql.includes('UPDATE document_shares') &&
          sql.includes('SET revoked_at = NOW()') &&
          sql.includes('WHERE document_id = $1 AND revoked_at IS NULL')
        ) {
          for (const sh of s.shares) {
            if (sh.document_id === String(params[0]) && sh.revoked_at === null) {
              sh.revoked_at = new Date();
            }
          }
          return { rows: [] };
        }
        if (sql.includes('FROM document_shares s') && sql.includes('WHERE s.shared_with_user_id = $1')) {
          const rows = s.shares
            .filter((sh) => sh.shared_with_user_id === String(params[0]) && sh.revoked_at === null)
            .map((sh) => {
              const doc = s.documents.find((d) => d.id === sh.document_id && d.deleted_at === null);
              if (!doc) return null;
              const owner = s.users.find((u) => u.id === doc.owner_id);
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
          const rows = s.shares
            .filter((sh) => sh.document_id === String(params[0]) && sh.revoked_at === null)
            .map((sh) => {
              const recipient = s.users.find((u) => u.id === sh.shared_with_user_id);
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

        throw new Error(`Unexpected SQL in sharing test DB: ${sql}`);
      },
    };
  }

  const rootExecutor = makeExecutor(state);

  return {
    state,
    query: rootExecutor.query,
    async withTransaction(fn) {
      // Snapshot/rollback simulation so failed audit writes roll back state changes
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
        return await fn(rootExecutor);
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

async function signupAndGetCookie(baseUrl, email, password = 'StrongPassword!123') {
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

async function loginAndGetCookie(baseUrl, email, password = 'StrongPassword!123') {
  const getRes = await fetch(`${baseUrl}/login`);
  const cookie = extractCookie(getRes);
  const csrf = extractCsrf(await getRes.text());

  const postRes = await fetch(`${baseUrl}/login`, {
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

async function getCsrfFor(baseUrl, pathName, cookie) {
  const res = await fetch(`${baseUrl}${pathName}`, {
    headers: { Cookie: cookie },
  });
  assert.equal(res.status, 200);
  return extractCsrf(await res.text());
}

async function startTestServer() {
  setupEnv();
  clearSrcCache();

  const { createApp } = require('../src/app');
  const { createUsersService } = require('../src/services/users');
  const { createAuditService } = require('../src/services/audit');
  const { createPermissionsService } = require('../src/services/permissions');
  const { createDocumentsService } = require('../src/services/documents');

  const db = createTransactionalTestDb();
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

test('sharing, immediate revocation, Shared with me, and owner/admin logs work end to end', async () => {
  const ctx = await startTestServer();

  try {
    const aliceCookie = await signupAndGetCookie(ctx.baseUrl, 'alice@example.com');
    const bobCookie = await signupAndGetCookie(ctx.baseUrl, 'bob@example.com');
    await signupAndGetCookie(ctx.baseUrl, 'admin@example.com');
    // Promote admin@example.com in DB directly (signup can never make admin)
    ctx.db.state.users.find((u) => u.email === 'admin@example.com').role = 'admin';
    const adminCookie = await loginAndGetCookie(ctx.baseUrl, 'admin@example.com');

    // Alice uploads a PDF
    const aliceCsrf = await getCsrfFor(ctx.baseUrl, '/documents', aliceCookie);
    const pdfBytes = Buffer.from('%PDF-1.7\nSharedSecret');
    const form = new FormData();
    form.append('_csrf', aliceCsrf);
    form.append('document', new Blob([pdfBytes], { type: 'application/pdf' }), 'plan.pdf');
    await fetch(`${ctx.baseUrl}/documents/upload`, {
      method: 'POST',
      redirect: 'manual',
      headers: { Cookie: aliceCookie },
      body: form,
    });
    const docId = ctx.db.state.documents[0].id;
    const bobId = ctx.db.state.users.find((u) => u.email === 'bob@example.com').id;

    // Alice shares with Bob as 'view' only
    const manageCsrf = await getCsrfFor(ctx.baseUrl, `/documents/${docId}/manage`, aliceCookie);
    const shareRes = await fetch(`${ctx.baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: aliceCookie,
      },
      body: new URLSearchParams({
        _csrf: manageCsrf,
        email: 'bob@example.com',
        permission: 'view',
      }),
    });
    assert.equal(shareRes.status, 302);

    // Bob sees it in "Shared with me", can view, CANNOT download (404), CANNOT manage/logs (404)
    const bobShared = await fetch(`${ctx.baseUrl}/shared`, { headers: { Cookie: bobCookie } });
    assert.equal(bobShared.status, 200);
    assert.match(await bobShared.text(), /plan\.pdf/);

    const bobView = await fetch(`${ctx.baseUrl}/documents/${docId}/view`, { headers: { Cookie: bobCookie } });
    assert.equal(bobView.status, 200);

    const bobDownload = await fetch(`${ctx.baseUrl}/documents/${docId}/download`, { headers: { Cookie: bobCookie } });
    assert.equal(bobDownload.status, 404);

    const bobLogs = await fetch(`${ctx.baseUrl}/documents/${docId}/logs`, { headers: { Cookie: bobCookie } });
    assert.equal(bobLogs.status, 404);

    // Bob tries to share Alice's document -> 404
    const bobHomeCsrf = await getCsrfFor(ctx.baseUrl, '/documents', bobCookie);
    const bobShareAttempt = await fetch(`${ctx.baseUrl}/documents/${docId}/share`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: bobCookie,
      },
      body: new URLSearchParams({
        _csrf: bobHomeCsrf,
        email: 'admin@example.com',
        permission: 'download',
      }),
    });
    assert.equal(bobShareAttempt.status, 404);

    // Admin can view logs for Alice's document, and owner Alice can view logs too
    const ownerLogsRes = await fetch(`${ctx.baseUrl}/documents/${docId}/logs`, { headers: { Cookie: aliceCookie } });
    assert.equal(ownerLogsRes.status, 200);
    const ownerLogsHtml = await ownerLogsRes.text();
    assert.match(ownerLogsHtml, /upload/);
    assert.match(ownerLogsHtml, /share/);
    assert.match(ownerLogsHtml, /view/);

    const adminLogsRes = await fetch(`${ctx.baseUrl}/documents/${docId}/logs`, { headers: { Cookie: adminCookie } });
    assert.equal(adminLogsRes.status, 200);
    assert.match(await adminLogsRes.text(), /plan\.pdf/);

    // Admin revokes Bob's share -> works on the VERY NEXT request!
    const adminManageCsrf = await getCsrfFor(ctx.baseUrl, `/documents/${docId}/manage`, adminCookie);
    const revokeRes = await fetch(`${ctx.baseUrl}/documents/${docId}/revoke`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: adminCookie,
      },
      body: new URLSearchParams({
        _csrf: adminManageCsrf,
        userId: bobId,
      }),
    });
    assert.equal(revokeRes.status, 302);

    // Very next request from Bob -> 404 and gone from Shared with me
    const bobViewAfterRevoke = await fetch(`${ctx.baseUrl}/documents/${docId}/view`, {
      headers: { Cookie: bobCookie },
    });
    assert.equal(bobViewAfterRevoke.status, 404);

    const bobSharedAfterRevoke = await fetch(`${ctx.baseUrl}/shared`, {
      headers: { Cookie: bobCookie },
    });
    assert.doesNotMatch(await bobSharedAfterRevoke.text(), /plan\.pdf/);

    // Owner soft-deletes document -> gone from /documents and 404 on /view
    const deleteRes = await fetch(`${ctx.baseUrl}/documents/${docId}/delete`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: aliceCookie,
      },
      body: new URLSearchParams({ _csrf: manageCsrf }),
    });
    assert.equal(deleteRes.status, 302);

    const aliceDocsAfterDelete = await fetch(`${ctx.baseUrl}/documents`, { headers: { Cookie: aliceCookie } });
    assert.doesNotMatch(await aliceDocsAfterDelete.text(), /plan\.pdf/);

    const aliceViewAfterDelete = await fetch(`${ctx.baseUrl}/documents/${docId}/view`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(aliceViewAfterDelete.status, 404);

    // Audit log recorded delete even after soft delete
    assert.ok(ctx.db.state.auditLogs.some((l) => l.action === 'delete' && l.document_id === docId));
  } finally {
    await ctx.close();
  }
});

test('share, revoke, and softDelete roll back completely if audit logging fails inside transaction', async () => {
  setupEnv();
  clearSrcCache();

  const { createDocumentsService } = require('../src/services/documents');
  const db = createTransactionalTestDb();
  db.state.users.push(
    { id: '1', email: 'owner@example.com', password_hash: 'x', role: 'user', created_at: new Date() },
    { id: '2', email: 'viewer@example.com', password_hash: 'x', role: 'user', created_at: new Date() }
  );
  db.state.documents.push({
    id: '10',
    owner_id: '1',
    original_filename: 'doc.pdf',
    mime_type: 'application/pdf',
    size_bytes: 5,
    content: Buffer.from('%PDF-'),
    created_at: new Date(),
    deleted_at: null,
  });

  const failingAuditService = {
    async recordEvent() {
      throw new Error('simulated audit write failure');
    },
  };

  const documentsService = createDocumentsService({ db, auditService: failingAuditService });

  await assert.rejects(
    () =>
      documentsService.shareDocument({
        actorId: '1',
        documentId: '10',
        documentOwnerId: '1',
        targetEmail: 'viewer@example.com',
        permission: 'view',
      }),
    /simulated audit write failure/
  );
  assert.equal(db.state.shares.length, 0);

  // Seed an active share and verify revoke rolls back on audit failure
  db.state.shares.push({
    id: '1',
    document_id: '10',
    shared_with_user_id: '2',
    permission: 'view',
    created_by: '1',
    created_at: new Date(),
    revoked_at: null,
  });

  await assert.rejects(
    () =>
      documentsService.revokeShare({
        actorId: '1',
        documentId: '10',
        targetUserId: '2',
      }),
    /simulated audit write failure/
  );
  assert.equal(db.state.shares[0].revoked_at, null);

  await assert.rejects(
    () =>
      documentsService.softDeleteDocument({
        actorId: '1',
        documentId: '10',
      }),
    /simulated audit write failure/
  );
  assert.equal(db.state.documents[0].deleted_at, null);
});
