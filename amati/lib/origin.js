// Where the service runs and who it is. Sandbox work happens only in
// production, so a preview deploy never touches the shared sandbox.

const HTTPS_ORIGIN = /^https:\/\/[a-z0-9.-]+(:\d+)?$/i;

export function isProduction() {
  return process.env.VERCEL_ENV === 'production';
}

/** This service's canonical origin, or null when the project URL is unset or malformed. */
export function canonicalOrigin() {
  const host = process.env.VERCEL_PROJECT_PRODUCTION_URL?.trim();
  if (!host) return null;
  const origin = `https://${host}`;
  return HTTPS_ORIGIN.test(origin) ? origin.toLowerCase() : null;
}

/** A sandbox's public origin, or null when it is not a plain https origin. */
export function plainHttpsOrigin(domain) {
  const value = String(domain).trim().replace(/\/$/, '');
  return HTTPS_ORIGIN.test(value) ? value.toLowerCase() : null;
}
