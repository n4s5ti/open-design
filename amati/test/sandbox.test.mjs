import assert from 'node:assert/strict';
import { verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  SANDBOX_ORIGIN,
  SANDBOX_PRIVATE_PEM,
  SANDBOX_PUBLIC_PEM,
  SESSION_ID,
  SHA,
  fakeSandbox,
  realFetch,
  reset,
  sandboxKeys,
  state,
} from './helpers.mjs';

const { BOOT_SCRIPT, openDesignSandbox } = await import('../lib/sandbox.js');
const PROXY_SOURCE = readFileSync(new URL('../sandbox/auth-proxy.mjs', import.meta.url), 'utf8');

/** Checks a ready answer carries a valid one-time sign-in link; returns its claims. */
function assertSignIn(result) {
  assert.equal(result.status, 'ready');
  assert.equal(result.session, SESSION_ID);
  const url = new URL(result.url);
  assert.equal(url.origin, SANDBOX_ORIGIN);
  assert.equal(url.pathname, '/__amati/enter');
  const [payload, sig] = url.searchParams.get('t').split('.');
  assert.ok(verify(null, Buffer.from(payload), sandboxKeys.publicKey, Buffer.from(sig, 'base64url')));
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  assert.equal(claims.aud, SANDBOX_ORIGIN);
  assert.equal(claims.sid, SESSION_ID);
  assert.ok(claims.exp * 1000 > Date.now());
  assert.ok(claims.exp * 1000 <= Date.now() + 60_000);
  assert.ok(claims.jti.length >= 16);
  return claims;
}

test('starts Open Design at the deployed commit and returns a one-time sign-in link', async () => {
  reset();
  state.sandbox = fakeSandbox();
  const first = assertSignIn(await openDesignSandbox({ retry: true }));

  assert.equal(state.calls.length, 1);
  const [params] = state.calls;
  assert.equal(params.name, 'amati-design-test');
  assert.equal(params.resume, true);
  assert.deepEqual(params.ports, [7456]);

  const { started } = state.sandbox;
  assert.equal(started.cmd, 'flock');
  assert.equal(started.env.OD_REF, SHA);
  assert.equal(started.env.OD_REPO, 'https://github.com/n4s5ti/open-design.git');
  assert.equal(started.env.OD_PORT, '7457');
  assert.equal(started.env.OD_ALLOWED_ORIGINS, SANDBOX_ORIGIN);
  assert.equal(started.env.OD_PUBLIC_BASE_URL, SANDBOX_ORIGIN);
  assert.equal(started.env.AMATI_PROXY_PORT, '7456');
  assert.equal(started.env.AMATI_PUBLIC_ORIGIN, SANDBOX_ORIGIN);
  assert.equal(started.env.AMATI_SESSION_ID, SESSION_ID);
  assert.equal(started.env.AMATI_GRANT_PUBLIC_KEY, SANDBOX_PUBLIC_PEM);

  // Only the public key reaches the sandbox: no private key, no service secret.
  const startedJson = JSON.stringify(started);
  assert.ok(!startedJson.includes('PRIVATE KEY'));
  assert.ok(!startedJson.includes(SANDBOX_PRIVATE_PEM.split('\n')[1]));
  assert.ok(!startedJson.includes(process.env.DESIGN_SESSION_SECRET));
  assert.deepEqual(state.sandbox.files, [
    { path: '/vercel/sandbox/.amati/auth-proxy.mjs', content: PROXY_SOURCE },
  ]);

  const second = assertSignIn(await openDesignSandbox({ retry: false }));
  assert.notEqual(second.jti, first.jti);
});

test('the boot script builds the fork by commit and keeps the Open Design entry points', () => {
  assert.match(BOOT_SCRIPT, /git init/);
  assert.match(BOOT_SCRIPT, /git fetch --depth 1 origin "\$OD_REF"/);
  assert.match(BOOT_SCRIPT, /git checkout -q FETCH_HEAD/);
  assert.doesNotMatch(BOOT_SCRIPT, /git clone/);
  assert.match(BOOT_SCRIPT, /--filter @open-design\/daemon build/);
  assert.match(BOOT_SCRIPT, /--filter @open-design\/web build/);
  assert.match(
    BOOT_SCRIPT,
    /apps\/daemon\/dist\/cli\.js daemon start --headless --serve-web --host 127\.0\.0\.1 --port "\$OD_PORT"/,
  );
});

test('a sandbox that cannot start reports failed', async (t) => {
  reset();
  t.mock.method(console, 'error', () => { });
  assert.deepEqual(await openDesignSandbox({ retry: true }), { status: 'failed' });

  state.sandbox = fakeSandbox({ boot: 'failed' });
  assert.deepEqual(await openDesignSandbox({ retry: false }), { status: 'failed' });
  assert.equal(state.sandbox.started, null);

  assertSignIn(await openDesignSandbox({ retry: true }));
});

test('a boot already in progress reports starting and launches nothing', async () => {
  reset();
  state.sandbox = fakeSandbox({ boot: 'busy' });
  assert.deepEqual(await openDesignSandbox({ retry: false }), { status: 'starting' });
  assert.equal(state.sandbox.started, null);
});

test('without a sandbox name, a commit sha or a valid signing key it fails closed and never calls Vercel', async (t) => {
  t.mock.method(console, 'error', () => { });
  const cases = {
    'sandbox name': () => delete process.env.OPEN_DESIGN_SANDBOX_NAME,
    'commit sha unset': () => delete process.env.VERCEL_GIT_COMMIT_SHA,
    'commit sha malformed': () => (process.env.VERCEL_GIT_COMMIT_SHA = 'main'),
    'signing key unset': () => delete process.env.SANDBOX_GRANT_PRIVATE_KEY,
    'signing key garbage': () => (process.env.SANDBOX_GRANT_PRIVATE_KEY = 'not a key'),
  };
  for (const [name, breakIt] of Object.entries(cases)) {
    reset();
    state.sandbox = fakeSandbox();
    breakIt();
    assert.deepEqual(await openDesignSandbox({ retry: true }), { status: 'failed' }, name);
    assert.equal(state.calls.length, 0, name);
    assert.equal(state.sandbox.started, null, name);
  }
});

test('a link from the service signs in at the proxy booted with the sandbox env', async (t) => {
  reset();
  state.sandbox = fakeSandbox();
  const { url } = await openDesignSandbox({ retry: true });
  const { env } = state.sandbox.started;

  const { createAuthProxy } = await import('../sandbox/auth-proxy.mjs');
  const proxy = createAuthProxy({
    upstreamPort: 1,
    publicOrigin: env.AMATI_PUBLIC_ORIGIN,
    sessionId: env.AMATI_SESSION_ID,
    grantPublicKey: env.AMATI_GRANT_PUBLIC_KEY,
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  t.after(() => proxy.close());
  const { port } = proxy.address();

  const response = await realFetch(`http://127.0.0.1:${port}/__amati/enter${new URL(url).search}`, {
    redirect: 'manual',
  });
  assert.equal(response.status, 302);
  assert.ok(response.headers.get('set-cookie')?.startsWith('__Host-amati_od='));
});
