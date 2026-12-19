import { createPublicKey, verify } from 'node:crypto';

// The AMATI → Amati Design handoff: `<payload>.<signature>`, both base64url.
// The payload is JSON `{ aud, sub, exp, jti }`; the signature is Ed25519 over
// the payload's base64url text. AMATI authorizes; this side only verifies.
const GRANT_MAX_MS = 60_000;
const CLOCK_SKEW_MS = 5_000;

/**
 * Creates a verifier that remembers every grant it accepted, so a link works
 * once per instance. Returns the claims, or null for any failure.
 */
export function createGrantVerifier() {
  const used = new Map();

  return function verifyGrant(token, { publicKeyPem, audience, now = Date.now() }) {
    if (typeof token !== 'string' || token.length > 1024) return null;
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) return null;
    if (!publicKeyPem || !audience) return null;

    let key;
    try {
      key = createPublicKey(publicKeyPem);
    } catch {
      return null;
    }
    if (key.asymmetricKeyType !== 'ed25519') return null;

    const [payloadPart, sigPart] = token.split('.');
    const payloadBytes = Buffer.from(payloadPart, 'base64url');
    const sigBytes = Buffer.from(sigPart, 'base64url');
    // One grant, one spelling: refuse encodings that only differ in unused bits.
    if (sigBytes.length !== 64 || sigBytes.toString('base64url') !== sigPart) return null;
    if (payloadBytes.toString('base64url') !== payloadPart) return null;

    let valid = false;
    try {
      valid = verify(null, Buffer.from(payloadPart), key, sigBytes);
    } catch {
      valid = false;
    }
    if (!valid) return null;

    let claims;
    try {
      claims = JSON.parse(payloadBytes.toString('utf8'));
    } catch {
      return null;
    }
    if (!claims || typeof claims !== 'object') return null;

    const { aud, sub, exp, jti } = claims;
    if (aud !== audience) return null;
    if (typeof sub !== 'string' || sub === '' || sub.length > 128) return null;
    if (!Number.isInteger(exp) || exp * 1000 + CLOCK_SKEW_MS <= now) return null;
    if (exp * 1000 > now + GRANT_MAX_MS + CLOCK_SKEW_MS) return null;
    if (typeof jti !== 'string' || !/^[A-Za-z0-9_-]{16,64}$/.test(jti)) return null;

    for (const [id, expiresAt] of used) if (expiresAt <= now) used.delete(id);
    if (used.has(jti)) return null;
    used.set(jti, exp * 1000 + CLOCK_SKEW_MS);
    return claims;
  };
}
