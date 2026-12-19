// Shared test setup. Import it first, then load the service with a dynamic
// import: `@vercel/sandbox` is stubbed through a module hook that has to be in
// place before lib/sandbox.js is resolved.
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { registerHooks } from 'node:module';

export const state = (globalThis.__amatiDesignTest = { sandbox: null, calls: [] });

export const CANONICAL = 'https://design.amati.test';
export const FRAME_ANCESTOR = 'https://amati.test';
export const SANDBOX_ORIGIN = 'https://sb-design.vercel.run';
export const SESSION_ID = 'sess-design-1';
export const SHA = '0123456789abcdef0123456789abcdef01234567';

/** AMATI's handoff key pair; the service only ever holds the public half. */
export const amatiKeys = generateKeyPairSync('ed25519');
/** The service's own key pair for sandbox grants. */
export const sandboxKeys = generateKeyPairSync('ed25519');
export const SANDBOX_PRIVATE_PEM = sandboxKeys.privateKey.export({ type: 'pkcs8', format: 'pem' });
export const SANDBOX_PUBLIC_PEM = sandboxKeys.publicKey.export({ type: 'spki', format: 'pem' });

export function resetEnv() {
  process.env.VERCEL_ENV = 'production';
  process.env.VERCEL_PROJECT_PRODUCTION_URL = 'design.amati.test';
  process.env.VERCEL_GIT_COMMIT_SHA = SHA;
  process.env.OPEN_DESIGN_SANDBOX_NAME = 'amati-design-test';
  process.env.DESIGN_SESSION_SECRET = randomBytes(32).toString('base64url');
  process.env.AMATI_FRAME_ANCESTORS = FRAME_ANCESTOR;
  process.env.AMATI_GRANT_PUBLIC_KEY = amatiKeys.publicKey.export({ type: 'spki', format: 'pem' });
  process.env.SANDBOX_GRANT_PRIVATE_KEY = SANDBOX_PRIVATE_PEM;
}

export function reset() {
  resetEnv();
  state.sandbox = null;
  state.calls = [];
}

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@vercel/sandbox') return { url: 'stub:@vercel/sandbox', shortCircuit: true };
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === 'stub:@vercel/sandbox') {
      return {
        format: 'module',
        shortCircuit: true,
        source: `
          const s = globalThis.__amatiDesignTest;
          export const Sandbox = {
            getOrCreate: async (params) => {
              s.calls.push(params);
              if (!s.sandbox) throw new Error('sandbox unavailable');
              return s.sandbox;
            },
          };
        `,
      };
    }
    return nextLoad(url, context);
  },
});

// The sandbox proxy answers its health check only once a boot has been
// launched; every other URL (the test's own HTTP server) goes through.
export const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = String(input);
  if (url.startsWith(SANDBOX_ORIGIN)) {
    return new Response(null, {
      status: url === `${SANDBOX_ORIGIN}/__amati/health` && state.sandbox?.started ? 204 : 502,
    });
  }
  return realFetch(input, init);
};

export function fakeSandbox({ boot = 'idle' } = {}) {
  const sandbox = {
    started: null,
    files: null,
    expiresAt: new Date(Date.now() + 60 * 60_000),
    domain: (port) => {
      if (port === 7456) return SANDBOX_ORIGIN;
      throw new Error(`Port ${port} is not exposed`);
    },
    currentSession: () => ({ sessionId: SESSION_ID }),
    writeFiles: async (files) => {
      sandbox.files = files;
    },
    extendTimeout: async () => { },
    runCommand: async (params) => {
      if (params.detached) {
        sandbox.started = params;
        return {};
      }
      return { exitCode: 0, stdout: async () => `${boot}\n` };
    },
  };
  return sandbox;
}

const b64 = (value) => Buffer.from(value).toString('base64url');

/** A handoff grant exactly as AMATI mints it. */
export function amatiGrant(overrides = {}, key = amatiKeys.privateKey) {
  const claims = {
    aud: CANONICAL,
    sub: 'user-1',
    exp: Math.floor(Date.now() / 1000) + 60,
    jti: randomBytes(16).toString('base64url'),
    ...overrides,
  };
  const payload = b64(JSON.stringify(claims));
  return `${payload}.${sign(null, Buffer.from(payload), key).toString('base64url')}`;
}
