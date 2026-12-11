'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const session = require('express-session');

function clearAppModules() {
  const srcRoot = path.resolve(__dirname, '../src');
  for (const key of Object.keys(require.cache)) {
    if (key.startsWith(srcRoot)) {
      delete require.cache[key];
    }
  }
}

test('env config rejects missing DATABASE_URL or short SESSION_SECRET', () => {
  const prevDb = process.env.DATABASE_URL;
  const prevSecret = process.env.SESSION_SECRET;

  try {
    clearAppModules();
    process.env.DATABASE_URL = 'postgres://postgres:postgres@localhost:5432/trustvault';
    process.env.SESSION_SECRET = 'short-secret';
    assert.throws(() => require('../src/config/env'), /SESSION_SECRET must be at least 32/);

    clearAppModules();
    delete process.env.DATABASE_URL;
    process.env.SESSION_SECRET = 'a'.repeat(32);
    assert.throws(() => require('../src/config/env'), /Missing required environment variable: DATABASE_URL/);
  } finally {
    clearAppModules();
    if (prevDb === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = prevDb;
    if (prevSecret === undefined) delete process.env.SESSION_SECRET;
    else process.env.SESSION_SECRET = prevSecret;
  }
});

test('app serves GET / with security headers and 404 for unknown routes', async () => {
  const prevDb = process.env.DATABASE_URL;
  const prevSecret = process.env.SESSION_SECRET;

  process.env.DATABASE_URL = 'postgres://postgres:postgres@localhost:5432/trustvault';
  process.env.SESSION_SECRET = 'a'.repeat(32);
  clearAppModules();

  const { createApp } = require('../src/app');
  const app = createApp({ sessionStore: new session.MemoryStore() });
  const server = http.createServer(app);

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const homeRes = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(homeRes.status, 200);
    assert.equal(homeRes.headers.get('x-powered-by'), null);
    assert.equal(homeRes.headers.get('x-content-type-options'), 'nosniff');
    const homeHtml = await homeRes.text();
    assert.match(homeHtml, /TrustVault/);

    const missingRes = await fetch(`http://127.0.0.1:${port}/does-not-exist`);
    assert.equal(missingRes.status, 404);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    clearAppModules();
    if (prevDb === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = prevDb;
    if (prevSecret === undefined) delete process.env.SESSION_SECRET;
    else process.env.SESSION_SECRET = prevSecret;
  }
});
