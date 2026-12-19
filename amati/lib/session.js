import { createHmac, timingSafeEqual } from 'node:crypto';

// A stateless session: `<payload>.<mac>`, payload = base64url(JSON {sub, exp}),
// mac = base64url(HMAC-SHA256(payload)) keyed by DESIGN_SESSION_SECRET.
export const SESSION_COOKIE = '__Host-amati_design';
export const SESSION_TTL_S = 8 * 60 * 60;

function secret() {
  const value = process.env.DESIGN_SESSION_SECRET;
  return typeof value === 'string' && value.length >= 32 ? value : null;
}

function mac(payload, key) {
  return createHmac('sha256', key).update(payload).digest();
}

/** A signed session value for this AMATI user, or null when the secret is unset or weak. */
export function createSession(sub, now = Date.now()) {
  const key = secret();
  if (!key) return null;
  const payload = Buffer.from(
    JSON.stringify({ sub, exp: Math.floor(now / 1000) + SESSION_TTL_S }),
  ).toString('base64url');
  return `${payload}.${mac(payload, key).toString('base64url')}`;
}

/** Set-Cookie value for a session. Partitioned + SameSite=None: it lives inside AMATI's iframe. */
export function sessionCookie(value) {
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=${SESSION_TTL_S}`;
}

/** The session's claims from a Cookie header, or null when absent, forged or expired. */
export function readSession(cookieHeader, now = Date.now()) {
  const key = secret();
  if (!key || typeof cookieHeader !== 'string') return null;
  for (const pair of cookieHeader.split(';')) {
    const trimmed = pair.trim();
    const eq = trimmed.indexOf('=');
    if (eq < 0 || trimmed.slice(0, eq) !== SESSION_COOKIE) continue;
    const value = trimmed.slice(eq + 1);
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value) || value.length > 1024) continue;
    const [payload, signature] = value.split('.');
    const given = Buffer.from(signature, 'base64url');
    const expected = mac(payload, key);
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) continue;
    let claims;
    try {
      claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    } catch {
      continue;
    }
    if (!claims || typeof claims.sub !== 'string' || !Number.isInteger(claims.exp)) continue;
    if (claims.exp * 1000 <= now) continue;
    return claims;
  }
  return null;
}
