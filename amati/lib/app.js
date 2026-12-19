import { createGrantVerifier } from './grant.js';
import { canonicalOrigin, isProduction } from './origin.js';
import { createSession, readSession, sessionCookie } from './session.js';
import { renderShell } from './shell.js';
import { openDesignSandbox } from './sandbox.js';

const MAX_BODY_BYTES = 1024;
const verifyGrant = createGrantVerifier();

function send(response, status, body, headers = {}) {
  response.writeHead(status, {
    'Cache-Control': 'private, no-store, max-age=0',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    ...headers,
    ...(body === undefined ? {} : { 'Content-Length': Buffer.byteLength(body) }),
  });
  response.end(body);
}

function text(response, status, message) {
  send(response, status, `${message}\n`, { 'Content-Type': 'text/plain; charset=utf-8' });
}

function json(response, status, value) {
  send(response, status, JSON.stringify(value), {
    'Content-Type': 'application/json; charset=utf-8',
  });
}

/** The request body as JSON; anything unreadable, oversized or not an object is `{}`. */
async function readJson(request) {
  let size = 0;
  const chunks = [];
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) return {};
    chunks.push(chunk);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}

/** GET /enter?t=<AMATI grant>: trade the handoff for a session cookie. */
function enter(url, response) {
  const origin = canonicalOrigin();
  const claims = origin
    ? verifyGrant(url.searchParams.get('t'), {
      publicKeyPem: process.env.AMATI_GRANT_PUBLIC_KEY?.trim(),
      audience: origin,
    })
    : null;
  const session = claims ? createSession(claims.sub) : null;
  if (!session) return text(response, 401, 'Open Amati Design from AMATI admin → Design.');
  send(response, 303, undefined, { Location: '/', 'Set-Cookie': sessionCookie(session) });
}

/** POST /api/open: start or resume Open Design and report where it stands. */
async function open(request, response) {
  if (!readSession(request.headers.cookie)) return text(response, 401, 'Not signed in.');
  const origin = canonicalOrigin();
  if (!origin || request.headers.origin !== origin) return text(response, 403, 'Forbidden.');
  if (!isProduction()) return json(response, 503, { status: 'failed' });

  const body = await readJson(request);
  const state = await openDesignSandbox({ retry: body.retry === true });
  if (state.status === 'ready') return json(response, 200, { status: 'ready', url: state.url });
  if (state.status === 'starting') return json(response, 200, { status: 'starting' });
  return json(response, 503, { status: 'failed' });
}

export async function handle(request, response) {
  let url;
  try {
    url = new URL(request.url ?? '/', 'http://service');
  } catch {
    return text(response, 400, 'Bad request.');
  }
  const method = request.method ?? 'GET';

  if (url.pathname === '/enter' && method === 'GET') return enter(url, response);

  if (url.pathname === '/' && method === 'GET') {
    if (!readSession(request.headers.cookie)) {
      return text(response, 401, 'Open Amati Design from AMATI admin → Design.');
    }
    const { html, csp } = renderShell();
    return send(response, 200, html, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': csp,
    });
  }

  if (url.pathname === '/api/open' && method === 'POST') return open(request, response);

  return text(response, 404, 'Not found.');
}
