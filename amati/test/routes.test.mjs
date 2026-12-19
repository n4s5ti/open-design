import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import http from 'node:http';
import test, { after, before } from 'node:test';
import {
  CANONICAL,
  FRAME_ANCESTOR,
  SANDBOX_ORIGIN,
  SANDBOX_PUBLIC_PEM,
  SHA,
  amatiGrant,
  fakeSandbox,
  realFetch,
  reset,
  state,
} from './helpers.mjs';

const { handle } = await import('../lib/app.js');
const { SESSION_COOKIE, createSession } = await import('../lib/session.js');

let server;
let base;

before(async () => {
  server = http.createServer((req, res) => {
    handle(req, res).catch(() => res.destroy());
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server.closeAllConnections();
  server.close();
});

function call(path, { method = 'GET', headers = {}, body } = {}) {
  return realFetch(base + path, { method, headers, body, redirect: 'manual' });
}

function enter(token) {
  return call(`/enter?t=${encodeURIComponent(token)}`);
}

async function signIn(sub = 'user-1') {
  const response = await enter(amatiGrant({ sub }));
  assert.equal(response.status, 303);
  return response.headers.get('set-cookie').split(';')[0];
}

function open(headers, body = {}) {
  return call('/api/open', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

test('a valid grant sets the session cookie and redirects to the shell', async () => {
  reset();
  const response = await enter(amatiGrant({ sub: 'user-42' }));
  assert.equal(response.status, 303);
  assert.equal(response.headers.get('location'), '/');
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  const setCookie = response.headers.get('set-cookie');
  assert.match(
    setCookie,
    new RegExp(
      `^${SESSION_COOKIE}=[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=28800$`,
    ),
  );
  assert.ok(!setCookie.includes('Domain='));

  const cookie = setCookie.split(';')[0];
  const [payload] = cookie.slice(SESSION_COOKIE.length + 1).split('.');
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  assert.equal(claims.sub, 'user-42');
  assert.ok(Math.abs(claims.exp * 1000 - (Date.now() + 8 * 3600_000)) < 10_000);
});

test('bad, expired, foreign or replayed grants are refused with 401 and no cookie', async () => {
  reset();
  const now = Math.floor(Date.now() / 1000);
  const valid = amatiGrant();
  const [, validSig] = valid.split('.');
  const tampered = `${Buffer.from(
    JSON.stringify({ aud: CANONICAL, sub: 'admin', exp: now + 30, jti: 'abcdefghijklmnop' }),
  ).toString('base64url')}.${validSig}`;
  const replayed = amatiGrant();
  assert.equal((await enter(replayed)).status, 303);

  const cases = {
    expired: amatiGrant({ exp: now - 10 }),
    'too long-lived': amatiGrant({ exp: now + 3600 }),
    'wrong aud': amatiGrant({ aud: 'https://other.amati.test' }),
    'no sub': amatiGrant({ sub: undefined }),
    'wrong key': amatiGrant({}, generateKeyPairSync('ed25519').privateKey),
    tampered,
    replayed,
    garbage: 'abc',
  };
  for (const [name, token] of Object.entries(cases)) {
    const response = await enter(token);
    assert.equal(response.status, 401, name);
    assert.equal(response.headers.get('set-cookie'), null, name);
    assert.match(response.headers.get('content-type'), /^text\/plain/, name);
  }
  const missing = await call('/enter');
  assert.equal(missing.status, 401);
  assert.equal(missing.headers.get('set-cookie'), null);
});

test('a grant is refused without the AMATI public key or the session secret', async () => {
  reset();
  delete process.env.AMATI_GRANT_PUBLIC_KEY;
  assert.equal((await enter(amatiGrant())).status, 401);
  reset();
  delete process.env.DESIGN_SESSION_SECRET;
  const response = await enter(amatiGrant());
  assert.equal(response.status, 401);
  assert.equal(response.headers.get('set-cookie'), null);
});

test('the shell needs a session and frames only AMATI', async () => {
  reset();
  for (const headers of [
    {},
    { cookie: `${SESSION_COOKIE}=forged.forged` },
    { cookie: `${SESSION_COOKIE}=${createSession('user-1', Date.now() - 9 * 3600_000)}` },
  ]) {
    const response = await call('/', { headers });
    assert.equal(response.status, 401);
    assert.match(response.headers.get('content-type'), /^text\/plain/);
  }

  // A cookie signed under another secret is forged.
  const foreign = createSession('user-1');
  process.env.DESIGN_SESSION_SECRET = 'x'.repeat(40);
  assert.equal((await call('/', { headers: { cookie: `${SESSION_COOKIE}=${foreign}` } })).status, 401);

  reset();
  const response = await call('/', { headers: { cookie: await signIn() } });
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /^text\/html/);
  assert.equal(response.headers.get('cache-control'), 'private, no-store, max-age=0');
  const csp = response.headers.get('content-security-policy');
  assert.ok(csp.includes(`frame-ancestors 'self' ${FRAME_ANCESTOR}`));
  const nonce = csp.match(/script-src 'nonce-([^']+)'/)[1];
  assert.ok(csp.includes(`style-src 'nonce-${nonce}'`));
  assert.ok(!csp.includes('unsafe-inline'));
  const html = await response.text();
  assert.ok(html.includes('Starting Amati Design'));
  assert.ok(html.includes(`<script nonce="${nonce}">`));
  assert.ok(html.includes('clipboard-read; clipboard-write; fullscreen'));
  assert.ok(html.includes("'allowfullscreen'"));
  assert.ok(html.includes('/api/open'));
});

test('opening Design needs a session and a same-origin request', async () => {
  reset();
  state.sandbox = fakeSandbox();
  const cookie = await signIn();

  assert.equal((await open({ origin: CANONICAL })).status, 401);
  assert.equal((await open({ origin: CANONICAL, cookie: `${SESSION_COOKIE}=forged.forged` })).status, 401);
  assert.equal((await open({ cookie, origin: 'https://amati.test' })).status, 403);
  assert.equal((await open({ cookie })).status, 403);
  assert.equal((await call('/api/open', { headers: { cookie, origin: CANONICAL } })).status, 404);
  assert.equal(state.calls.length, 0);
  assert.equal(state.sandbox.started, null);
});

test('preview deploys never touch the sandbox', async () => {
  reset();
  state.sandbox = fakeSandbox();
  const cookie = await signIn();
  process.env.VERCEL_ENV = 'preview';
  const response = await open({ cookie, origin: CANONICAL });
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { status: 'failed' });
  assert.equal(state.calls.length, 0);
});

test('a signed-in same-origin request starts the sandbox at the deployed commit', async () => {
  reset();
  state.sandbox = fakeSandbox();
  const cookie = await signIn();
  const response = await open({ cookie, origin: CANONICAL }, { retry: true });
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.status, 'ready');
  assert.equal(new URL(body.url).origin, SANDBOX_ORIGIN);
  assert.equal(new URL(body.url).pathname, '/__amati/enter');

  const { env } = state.sandbox.started;
  assert.equal(env.OD_REF, SHA);
  assert.equal(env.AMATI_GRANT_PUBLIC_KEY, SANDBOX_PUBLIC_PEM);
  assert.notEqual(env.AMATI_GRANT_PUBLIC_KEY, process.env.AMATI_GRANT_PUBLIC_KEY);
  assert.ok(!JSON.stringify(state.sandbox.started).includes('PRIVATE KEY'));
});

test('starting and failed sandboxes are reported as such', async (t) => {
  reset();
  t.mock.method(console, 'error', () => { });
  const cookie = await signIn();

  state.sandbox = fakeSandbox({ boot: 'busy' });
  let response = await open({ cookie, origin: CANONICAL });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: 'starting' });

  state.sandbox = null;
  response = await open({ cookie, origin: CANONICAL });
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { status: 'failed' });
});
