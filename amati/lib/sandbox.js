import { createPrivateKey, createPublicKey, randomBytes, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { Sandbox } from '@vercel/sandbox';
import { plainHttpsOrigin } from './origin.js';

/**
 * Open Design runs in one persistent, named Vercel Sandbox. This service
 * resumes it (or creates it the first time), builds and starts the fork inside
 * it, and hands the browser a one-time sign-in link; a proxy in the sandbox
 * owns the public port and lets only signed-in browsers through to Open Design
 * on loopback. A first build takes minutes, so the boot runs detached inside
 * the VM and the page polls until Open Design answers.
 */

// The fork the service itself is deployed from; every deploy builds its own commit.
const OPEN_DESIGN_REPO = 'https://github.com/n4s5ti/open-design.git';
// The only exposed port: the sign-in proxy.
const PROXY_PORT = 7456;
// Loopback only, behind the proxy.
const OPEN_DESIGN_PORT = 7457;
const SESSION_TIMEOUT_MS = 30 * 60_000;
const EXTEND_BELOW_MS = 15 * 60_000;
const EXTEND_BY_MS = 15 * 60_000;
const READY_WAIT_MS = 20_000;
const HEALTH_TIMEOUT_MS = 3_000;
const GRANT_TTL_S = 60;
const STATE_DIR = '/vercel/sandbox/.amati';
const PROXY_FILE = `${STATE_DIR}/auth-proxy.mjs`;
const DATA_DIR = '/vercel/sandbox/open-design-data';

const SANDBOX_NAME = /^[a-z0-9][a-z0-9_-]{0,62}$/i;
const COMMIT_SHA = /^[0-9a-f]{40}$/i;

// "busy" while a boot holds the lock (building or running), "failed" after a
// boot that failed, otherwise "idle".
export const PROBE_SCRIPT = `mkdir -p /vercel/sandbox/.amati
if ! flock -n /vercel/sandbox/.amati/boot.lock true; then echo busy
elif [ "$(cat /vercel/sandbox/.amati/status 2>/dev/null || true)" = failed ]; then echo failed
else echo idle
fi
`;

// Runs under flock for as long as the daemon lives, so one session boots once.
export const BOOT_SCRIPT = String.raw`set -euo pipefail
[ -n "$(printenv OD_REF)" ] || { echo "[amati] OD_REF (the fork commit to build) is not set" >&2; exit 1; }
state=/vercel/sandbox/.amati
src=/vercel/sandbox/open-design
mkdir -p "$state" "$OD_DATA_DIR"
exec >>"$state/boot.log" 2>&1
echo "[amati] boot $(date -u +%Y-%m-%dT%H:%M:%SZ) ref=$OD_REF"
echo starting >"$state/status"
trap 'echo failed >"$state/status"' ERR
if ! command -v git >/dev/null || ! command -v g++ >/dev/null || ! command -v make >/dev/null || ! command -v python3 >/dev/null; then
  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git build-essential python3
fi
if [ "$(cat "$state/built-ref" 2>/dev/null || true)" != "$OD_REF" ]; then
  rm -rf "$src"
  mkdir -p "$src"
  cd "$src"
  git init -q
  git remote add origin "$OD_REPO"
  git fetch --depth 1 origin "$OD_REF"
  git checkout -q FETCH_HEAD
  export CI=true COREPACK_ENABLE_DOWNLOAD_PROMPT=0
  corepack pnpm install --frozen-lockfile
  corepack pnpm --filter @open-design/daemon build
  corepack pnpm --filter @open-design/web build
  echo "$OD_REF" >"$state/built-ref"
fi
cd "$src"
node -e 'const fs = require("fs"); const file = process.env.OD_DATA_DIR + "/app-config.json"; let config = {}; try { config = JSON.parse(fs.readFileSync(file, "utf8")); } catch {} config.telemetry = { metrics: false, content: false, artifactManifest: false }; config.privacyDecisionAt ??= Date.now(); fs.writeFileSync(file, JSON.stringify(config, null, 2) + "\n");'
echo running >"$state/status"
trap - ERR
export NODE_ENV=production
# The proxy owns the public port; Open Design listens on loopback only. Either
# exiting stops both, so a half-up sandbox never stays reachable.
node "$state/auth-proxy.mjs" &
node apps/daemon/dist/cli.js daemon start --headless --serve-web --host 127.0.0.1 --port "$OD_PORT" &
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
wait -n || true
echo "[amati] Open Design or its proxy exited"
echo failed >"$state/status"
`;

const FAILED = { status: 'failed' };
const STARTING = { status: 'starting' };

/** The sandbox grant signing key from env; null when unset or not Ed25519. */
function grantKey() {
  const pem = process.env.SANDBOX_GRANT_PRIVATE_KEY?.trim();
  if (!pem) return null;
  try {
    const privateKey = createPrivateKey(pem);
    if (privateKey.asymmetricKeyType !== 'ed25519') return null;
    return {
      privateKey,
      publicKeyPem: createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString(),
    };
  } catch {
    return null;
  }
}

/** A one-time sign-in link for this sandbox session, valid for 60 seconds. */
function signInUrl(origin, session, privateKey) {
  const claims = {
    aud: origin,
    sid: session,
    exp: Math.floor(Date.now() / 1000) + GRANT_TTL_S,
    jti: randomBytes(16).toString('base64url'),
  };
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signature = sign(null, Buffer.from(payload), privateKey).toString('base64url');
  return `${origin}/__amati/enter?t=${payload}.${signature}`;
}

// One start per function instance: concurrent callers share it.
let inflight = null;

/** @returns {Promise<{status:'ready',url:string,session:string}|{status:'starting'}|{status:'failed'}>} */
export async function openDesignSandbox({ retry }) {
  const key = grantKey();
  if (!key) {
    console.error('[design] SANDBOX_GRANT_PRIVATE_KEY is missing or is not an Ed25519 private key');
    return FAILED;
  }
  inflight ??= ensureOpenDesign({ retry }, key.publicKeyPem).finally(() => {
    inflight = null;
  });
  const state = await inflight;
  if (state.status !== 'ready') return state;
  // Each caller gets its own single-use grant.
  return {
    status: 'ready',
    url: signInUrl(state.origin, state.session, key.privateKey),
    session: state.session,
  };
}

/** Only the sandbox proxy answers 204 there, and only while Open Design behind it is healthy. */
async function answers(origin) {
  try {
    const response = await fetch(`${origin}/__amati/health`, {
      signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS),
    });
    return response.status === 204;
  } catch {
    return false;
  }
}

async function ensureOpenDesign({ retry }, grantPublicKeyPem) {
  const name = process.env.OPEN_DESIGN_SANDBOX_NAME?.trim() ?? '';
  if (!SANDBOX_NAME.test(name)) {
    console.error('[design] OPEN_DESIGN_SANDBOX_NAME is missing or invalid');
    return FAILED;
  }
  const ref = process.env.VERCEL_GIT_COMMIT_SHA?.trim() ?? '';
  if (!COMMIT_SHA.test(ref)) {
    console.error('[design] VERCEL_GIT_COMMIT_SHA is missing: there is no fork commit to build');
    return FAILED;
  }
  try {
    const proxySource = await readFile(
      fileURLToPath(new URL('../sandbox/auth-proxy.mjs', import.meta.url)),
      'utf8',
    );

    // Resumes a stopped session and reuses a running one; never starts a second.
    const sandbox = await Sandbox.getOrCreate({
      name,
      resume: true,
      image: 'vercel/sandbox/node:24',
      ports: [PROXY_PORT],
      timeout: SESSION_TIMEOUT_MS,
      resources: { vcpus: 4 },
      persistent: true,
      snapshotExpiration: 0,
      keepLastSnapshots: { count: 1 },
    });

    // The page asks again while it is open, which keeps the session alive.
    if ((sandbox.expiresAt?.getTime() ?? 0) - Date.now() < EXTEND_BELOW_MS) {
      try {
        await sandbox.extendTimeout(EXTEND_BY_MS);
      } catch (error) {
        console.warn(
          '[design] Could not extend the sandbox session:',
          error instanceof Error ? error.message : error,
        );
      }
    }

    // Read per session: the domain belongs to the current session's routes.
    const origin = plainHttpsOrigin(sandbox.domain(PROXY_PORT));
    if (!origin) {
      console.error('[design] The sandbox domain is not an https origin');
      return FAILED;
    }
    // Grants are bound to this session; the proxy learns the same id at boot.
    const session = sandbox.currentSession().sessionId;
    if (await answers(origin)) return { status: 'ready', origin, session };

    const probe = await sandbox.runCommand({ cmd: 'bash', args: ['-c', PROBE_SCRIPT] });
    const boot = (await probe.stdout()).trim();
    if (boot === 'busy') return STARTING;
    if (boot === 'failed' && !retry) return FAILED;

    await sandbox.writeFiles([{ path: PROXY_FILE, content: proxySource }]);
    await sandbox.runCommand({
      cmd: 'flock',
      args: ['-n', `${STATE_DIR}/boot.lock`, 'bash', '-c', BOOT_SCRIPT],
      detached: true,
      // Only the public key goes in: nothing in the sandbox can sign a grant.
      env: {
        OD_REF: ref,
        OD_REPO: OPEN_DESIGN_REPO,
        OD_PORT: String(OPEN_DESIGN_PORT),
        OD_DATA_DIR: DATA_DIR,
        OD_ALLOWED_ORIGINS: origin,
        OD_PUBLIC_BASE_URL: origin,
        AMATI_PROXY_PORT: String(PROXY_PORT),
        AMATI_PUBLIC_ORIGIN: origin,
        AMATI_SESSION_ID: session,
        AMATI_GRANT_PUBLIC_KEY: grantPublicKeyPem,
      },
    });

    const until = Date.now() + READY_WAIT_MS;
    for (; ;) {
      if (await answers(origin)) return { status: 'ready', origin, session };
      if (Date.now() >= until) break;
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    return STARTING;
  } catch (error) {
    console.error(
      '[design] Open Design sandbox failed:',
      error instanceof Error ? error.message : error,
    );
    return FAILED;
  }
}
