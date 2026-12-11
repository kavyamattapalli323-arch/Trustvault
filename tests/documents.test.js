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

function createInMemoryStoreDb() {
  const users = [];
  const documents = [];
  const auditLogs = [];
  let nextUserId = 1;
  let nextDocId = 1;
  let nextAuditId = 1;

  const client = {
    async query(sql, params = []) {
      if (sql.startsWith('LOCK TABLE audit_log IN EXCLUSIVE MODE')) {
        return { rows: [] };
      }
      if (sql.includes('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1')) {
        const last = auditLogs[auditLogs.length - 1];
        return { rows: last ? [{ hash: last.hash }] : [] };
      }
      if (sql.includes('INSERT INTO audit_log')) {
        const [actorId, action, documentId, createdAtIso, prevHash, hash] = params;
        const row = {
          id: String(nextAuditId++),
          actor_id: String(actorId),
          action,
          document_id: documentId === null ? null : String(documentId),
          created_at: new Date(createdAtIso),
          prev_hash: prevHash,
          hash,
        };
        auditLogs.push(row);
        return { rows: [row] };
      }
      if (sql.includes('INSERT INTO documents')) {
        const [ownerId, originalFilename, mimeType, sizeBytes, content] = params;
        const doc = {
          id: String(nextDocId++),
          owner_id: String(ownerId),
          original_filename: originalFilename,
          mime_type: mimeType,
          size_bytes: sizeBytes,
          content: Buffer.from(content),
          created_at: new Date(),
        };
        documents.push(doc);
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
      throw new Error(`Unexpected tx SQL: ${sql}`);
    },
  };

  return {
    users,
    documents,
    auditLogs,
    async query(sql, params = []) {
      if (sql.includes('INSERT INTO users')) {
        const [email, passwordHash] = params;
        const user = {
          id: String(nextUserId++),
          email,
          password_hash: passwordHash,
          role: 'user',
          created_at: new Date(),
        };
        users.push(user);
        return { rows: [{ id: user.id, email: user.email, role: user.role, created_at: user.created_at }] };
      }
      if (sql.includes('SELECT id, email, password_hash, role FROM users WHERE email = $1')) {
        const found = users.find((u) => u.email === params[0]);
        return { rows: found ? [found] : [] };
      }
      if (sql.includes('FROM documents') && sql.includes('WHERE owner_id = $1')) {
        const owned = documents
          .filter((d) => d.owner_id === String(params[0]))
          .slice()
          .reverse()
          .map((d) => ({
            id: d.id,
            owner_id: d.owner_id,
            original_filename: d.original_filename,
            mime_type: d.mime_type,
            size_bytes: d.size_bytes,
            created_at: d.created_at,
          }));
        return { rows: owned };
      }
      if (sql.includes('SELECT id, owner_id, original_filename, mime_type, size_bytes, created_at') && sql.includes('WHERE id = $1')) {
        const doc = documents.find((d) => d.id === String(params[0]));
        if (!doc) return { rows: [] };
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
      if (sql.includes('SELECT content FROM documents WHERE id = $1')) {
        const doc = documents.find((d) => d.id === String(params[0]));
        return { rows: doc ? [{ content: doc.content }] : [] };
      }
      if (sql.includes('FROM document_shares')) {
        return { rows: [] };
      }
      throw new Error(`Unexpected pool SQL: ${sql}`);
    },
    async withTransaction(fn) {
      return fn(client);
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

async function signupUser(baseUrl, email, password = 'StrongPassword!123') {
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

async function startTestServer() {
  setupEnv();
  clearSrcCache();

  const { createApp } = require('../src/app');
  const { createUsersService } = require('../src/services/users');
  const { createAuditService } = require('../src/services/audit');
  const { createPermissionsService } = require('../src/services/permissions');
  const { createDocumentsService } = require('../src/services/documents');

  const db = createInMemoryStoreDb();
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

test('upload validates magic bytes and 5 MB limit, enforces CSRF, and stores in DB', async () => {
  const ctx = await startTestServer();

  try {
    const aliceCookie = await signupUser(ctx.baseUrl, 'alice@example.com');

    // Get CSRF token from /documents
    const docsPage = await fetch(`${ctx.baseUrl}/documents`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(docsPage.status, 200);
    assert.equal(docsPage.headers.get('cache-control'), 'no-store');
    const csrf = extractCsrf(await docsPage.text());

    // 1. Spoofed file (.pdf filename and application/pdf mimetype, but HTML content) -> 400
    const spoofForm = new FormData();
    spoofForm.append('_csrf', csrf);
    spoofForm.append(
      'document',
      new Blob([Buffer.from('<html><script>alert(1)</script></html>')], {
        type: 'application/pdf',
      }),
      'evil.pdf'
    );
    const spoofRes = await fetch(`${ctx.baseUrl}/documents/upload`, {
      method: 'POST',
      headers: { Cookie: aliceCookie },
      body: spoofForm,
    });
    assert.equal(spoofRes.status, 400);
    assert.match(await spoofRes.text(), /Invalid file content/);
    assert.equal(ctx.db.documents.length, 0);

    // 2. Oversized file (> 5 MB) -> 400
    const bigBuf = Buffer.concat([
      Buffer.from('%PDF-1.7\n'),
      Buffer.alloc(5 * 1024 * 1024 + 10, 0x41),
    ]);
    const bigForm = new FormData();
    bigForm.append('_csrf', csrf);
    bigForm.append('document', new Blob([bigBuf], { type: 'application/pdf' }), 'huge.pdf');
    const bigRes = await fetch(`${ctx.baseUrl}/documents/upload`, {
      method: 'POST',
      headers: { Cookie: aliceCookie },
      body: bigForm,
    });
    assert.equal(bigRes.status, 400);
    assert.match(await bigRes.text(), /5 MB/);
    assert.equal(ctx.db.documents.length, 0);

    // 3. Missing CSRF on upload -> 403
    const validPdf = Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\n');
    const noCsrfForm = new FormData();
    noCsrfForm.append('document', new Blob([validPdf], { type: 'application/pdf' }), 'report.pdf');
    const noCsrfRes = await fetch(`${ctx.baseUrl}/documents/upload`, {
      method: 'POST',
      headers: { Cookie: aliceCookie },
      body: noCsrfForm,
    });
    assert.equal(noCsrfRes.status, 403);
    assert.equal(ctx.db.documents.length, 0);

    // 4. Valid PDF, PNG, and JPG uploads succeed and log upload once each
    const validPng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    const validJpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46]);

    for (const [name, bytes, expectedMime] of [
      ['secret.pdf', validPdf, 'application/pdf'],
      ['diagram.png', validPng, 'image/png'],
      ['photo.jpg', validJpg, 'image/jpeg'],
    ]) {
      const form = new FormData();
      form.append('_csrf', csrf);
      form.append('document', new Blob([bytes], { type: 'application/octet-stream' }), name);
      const upRes = await fetch(`${ctx.baseUrl}/documents/upload`, {
        method: 'POST',
        redirect: 'manual',
        headers: { Cookie: aliceCookie },
        body: form,
      });
      assert.equal(upRes.status, 302);
      assert.equal(upRes.headers.get('location'), '/documents');
      const stored = ctx.db.documents[ctx.db.documents.length - 1];
      assert.equal(stored.mime_type, expectedMime);
      assert.deepEqual(stored.content, bytes);
    }

    assert.equal(ctx.db.documents.length, 3);
    assert.equal(ctx.db.auditLogs.length, 3);
    assert.deepEqual(
      ctx.db.auditLogs.map((l) => l.action),
      ['upload', 'upload', 'upload']
    );
  } finally {
    await ctx.close();
  }
});

test('owner can view/download with no-store and nosniff headers; unauthorized users get 404 and no audit entry', async () => {
  const ctx = await startTestServer();

  try {
    const aliceCookie = await signupUser(ctx.baseUrl, 'alice@example.com');
    const bobCookie = await signupUser(ctx.baseUrl, 'bob@example.com');

    const docsPage = await fetch(`${ctx.baseUrl}/documents`, {
      headers: { Cookie: aliceCookie },
    });
    const csrf = extractCsrf(await docsPage.text());

    const pdfBytes = Buffer.from('%PDF-1.7\nConfidential');
    const form = new FormData();
    form.append('_csrf', csrf);
    form.append('document', new Blob([pdfBytes], { type: 'application/pdf' }), 'contract.pdf');

    await fetch(`${ctx.baseUrl}/documents/upload`, {
      method: 'POST',
      redirect: 'manual',
      headers: { Cookie: aliceCookie },
      body: form,
    });

    const docId = ctx.db.documents[0].id;

    // Owner views document -> 200 + headers + 1 view log
    const viewRes = await fetch(`${ctx.baseUrl}/documents/${docId}/view`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(viewRes.status, 200);
    assert.equal(viewRes.headers.get('cache-control'), 'no-store');
    assert.equal(viewRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(viewRes.headers.get('content-type'), 'application/pdf');
    assert.match(viewRes.headers.get('content-disposition'), /^inline;/);
    assert.deepEqual(Buffer.from(await viewRes.arrayBuffer()), pdfBytes);

    // Owner downloads document -> 200 + headers + 1 download log
    const dlRes = await fetch(`${ctx.baseUrl}/documents/${docId}/download`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.headers.get('cache-control'), 'no-store');
    assert.equal(dlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(dlRes.headers.get('content-type'), 'application/pdf');
    assert.match(dlRes.headers.get('content-disposition'), /^attachment;/);
    assert.deepEqual(Buffer.from(await dlRes.arrayBuffer()), pdfBytes);

    // Non-owner Bob cannot see Alice's document in /documents
    const bobList = await fetch(`${ctx.baseUrl}/documents`, {
      headers: { Cookie: bobCookie },
    });
    assert.equal(bobList.status, 200);
    assert.doesNotMatch(await bobList.text(), /contract\.pdf/);

    // Non-owner Bob gets 404 on view & download
    const bobView = await fetch(`${ctx.baseUrl}/documents/${docId}/view`, {
      headers: { Cookie: bobCookie },
    });
    assert.equal(bobView.status, 404);

    const bobDl = await fetch(`${ctx.baseUrl}/documents/${docId}/download`, {
      headers: { Cookie: bobCookie },
    });
    assert.equal(bobDl.status, 404);

    // Unauthenticated outsider gets 404 on view & download, and non-numeric ID returns 404
    const anonView = await fetch(`${ctx.baseUrl}/documents/${docId}/view`);
    assert.equal(anonView.status, 404);

    const badIdView = await fetch(`${ctx.baseUrl}/documents/not-an-id/view`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(badIdView.status, 404);

    // Audit log has exactly upload, view, download (no entries from denied requests)
    assert.deepEqual(
      ctx.db.auditLogs.map((l) => ({ action: l.action, documentId: l.document_id })),
      [
        { action: 'upload', documentId: docId },
        { action: 'view', documentId: docId },
        { action: 'download', documentId: docId },
      ]
    );
  } finally {
    await ctx.close();
  }
});
