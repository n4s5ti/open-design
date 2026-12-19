// AMATI's sign-in proxy for Open Design. The Amati Design service writes this file into
// the sandbox on every boot. It owns the only public port: every request and
// WebSocket upgrade without a session cookie gets 401, and signed-in traffic
// goes to Open Design on loopback. It holds only the public key, so it can
// verify sign-in grants but never sign them. Plain Node, no dependencies.
import { createServer, request, get } from "node:http";
import { createPublicKey, randomBytes, verify } from "node:crypto";
import { pathToFileURL } from "node:url";

export const SESSION_COOKIE = "__Host-amati_od";
const SESSION_TTL_MS = 8 * 60 * 60_000;
const GRANT_MAX_MS = 60_000;
const CLOCK_SKEW_MS = 5_000;
const HEALTH_PATH = "/__amati/health";
const ENTER_PATH = "/__amati/enter";
const UPSTREAM_HEALTH_TIMEOUT_MS = 2_000;
const UNAUTHORIZED = "Open Design is available through Amati Design. Open it from AMATI admin → Design.\n";

export function createAuthProxy({ upstreamPort, publicOrigin, sessionId, grantPublicKey }) {
  if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) {
    throw new Error("Invalid upstream port");
  }
  if (typeof publicOrigin !== "string" || !/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(publicOrigin)) {
    throw new Error("Invalid public origin");
  }
  if (typeof sessionId !== "string" || sessionId === "") throw new Error("Invalid session id");
  const key = createPublicKey(grantPublicKey);
  if (key.asymmetricKeyType !== "ed25519") throw new Error("The grant key is not Ed25519");

  const sessions = new Map();
  const usedGrants = new Map();

  function prune(now) {
    for (const [value, expiresAt] of sessions) if (expiresAt <= now) sessions.delete(value);
    for (const [jti, expiresAt] of usedGrants) if (expiresAt <= now) usedGrants.delete(jti);
  }

  function grantClaims(token) {
    if (typeof token !== "string" || token.length > 1024) return null;
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) return null;
    const [payloadPart, sigPart] = token.split(".");
    const payloadBytes = Buffer.from(payloadPart, "base64url");
    const sigBytes = Buffer.from(sigPart, "base64url");
    // One grant, one spelling: refuse encodings that only differ in unused bits.
    if (sigBytes.length !== 64 || sigBytes.toString("base64url") !== sigPart) return null;
    if (payloadBytes.toString("base64url") !== payloadPart) return null;
    let valid = false;
    try {
      valid = verify(null, Buffer.from(payloadPart), key, sigBytes);
    } catch {
      valid = false;
    }
    if (!valid) return null;
    let claims;
    try {
      claims = JSON.parse(payloadBytes.toString("utf8"));
    } catch {
      return null;
    }
    if (!claims || typeof claims !== "object") return null;
    const now = Date.now();
    const { aud, sid, exp, jti } = claims;
    if (aud !== publicOrigin || sid !== sessionId) return null;
    if (!Number.isInteger(exp) || exp * 1000 <= now) return null;
    if (exp * 1000 > now + GRANT_MAX_MS + CLOCK_SKEW_MS) return null;
    if (typeof jti !== "string" || !/^[A-Za-z0-9_-]{16,64}$/.test(jti)) return null;
    if (usedGrants.has(jti)) return null;
    usedGrants.set(jti, exp * 1000);
    return claims;
  }

  function sessionFrom(cookieHeader) {
    if (typeof cookieHeader !== "string") return false;
    const now = Date.now();
    let found = false;
    for (const pair of cookieHeader.split(";")) {
      const trimmed = pair.trim();
      const eq = trimmed.indexOf("=");
      if (eq < 0 || trimmed.slice(0, eq) !== SESSION_COOKIE) continue;
      const value = trimmed.slice(eq + 1);
      const expiresAt = sessions.get(value);
      if (expiresAt === undefined) continue;
      if (expiresAt > now) found = true;
      else sessions.delete(value);
    }
    return found;
  }

  function forwardHeaders(headers) {
    const out = { ...headers };
    if (typeof out.cookie === "string") {
      const kept = out.cookie
        .split(";")
        .map((pair) => pair.trim())
        .filter((pair) => pair && !pair.startsWith(`${SESSION_COOKIE}=`));
      if (kept.length) out.cookie = kept.join("; ");
      else delete out.cookie;
    }
    return out;
  }

  function unauthorized(res) {
    res.writeHead(401, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Length": Buffer.byteLength(UNAUTHORIZED),
    });
    res.end(UNAUTHORIZED);
  }

  function rawHeaders(raw) {
    let out = "";
    for (let i = 0; i + 1 < raw.length; i += 2) out += `${raw[i]}: ${raw[i + 1]}\r\n`;
    return out;
  }

  const server = createServer((req, res) => {
    let url;
    try {
      url = new URL(req.url ?? "/", "http://proxy");
    } catch {
      unauthorized(res);
      return;
    }

    if (url.pathname === HEALTH_PATH) {
      const check = get(
        {
          host: "127.0.0.1",
          port: upstreamPort,
          path: "/api/health",
          timeout: UPSTREAM_HEALTH_TIMEOUT_MS,
        },
        (up) => {
          up.resume();
          const ok = (up.statusCode ?? 0) >= 200 && (up.statusCode ?? 0) < 300;
          res.writeHead(ok ? 204 : 503, { "Cache-Control": "no-store" });
          res.end();
        },
      );
      check.on("timeout", () => check.destroy(new Error("timeout")));
      check.on("error", () => {
        if (!res.headersSent) {
          res.writeHead(503, { "Cache-Control": "no-store" });
          res.end();
        }
      });
      return;
    }

    if (url.pathname === ENTER_PATH) {
      prune(Date.now());
      if (req.method !== "GET" || !grantClaims(url.searchParams.get("t"))) {
        unauthorized(res);
        return;
      }
      const value = randomBytes(32).toString("base64url");
      sessions.set(value, Date.now() + SESSION_TTL_MS);
      res.writeHead(302, {
        Location: "/",
        "Set-Cookie": `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=${SESSION_TTL_MS / 1000}`,
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
      });
      res.end();
      return;
    }

    const signedIn = sessionFrom(req.headers.cookie);
    if (url.pathname.startsWith("/__amati/")) {
      if (!signedIn) unauthorized(res);
      else {
        res.writeHead(404, { "Cache-Control": "no-store" });
        res.end();
      }
      return;
    }
    if (!signedIn) {
      unauthorized(res);
      return;
    }

    const upstream = request(
      {
        host: "127.0.0.1",
        port: upstreamPort,
        method: req.method,
        path: req.url,
        headers: forwardHeaders(req.headers),
      },
      (up) => {
        res.writeHead(up.statusCode ?? 502, up.headers);
        up.pipe(res);
      },
    );
    upstream.on("error", () => {
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Open Design is not answering.\n");
      } else res.destroy();
    });
    res.on("close", () => {
      if (!res.writableFinished) upstream.destroy();
    });
    req.pipe(upstream);
  });

  server.on("upgrade", (req, socket, head) => {
    if (!sessionFrom(req.headers.cookie)) {
      socket.end(
        `HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(UNAUTHORIZED)}\r\nConnection: close\r\n\r\n${UNAUTHORIZED}`,
      );
      return;
    }
    const upstream = request({
      host: "127.0.0.1",
      port: upstreamPort,
      method: req.method,
      path: req.url,
      headers: forwardHeaders(req.headers),
    });
    upstream.on("upgrade", (upRes, upSocket, upHead) => {
      socket.write(`HTTP/1.1 101 Switching Protocols\r\n${rawHeaders(upRes.rawHeaders)}\r\n`);
      if (upHead.length) socket.write(upHead);
      if (head.length) upSocket.write(head);
      const close = () => {
        socket.destroy();
        upSocket.destroy();
      };
      for (const s of [socket, upSocket]) {
        s.on("error", close);
        s.on("close", close);
      }
      upSocket.pipe(socket).pipe(upSocket);
    });
    upstream.on("response", (upRes) => {
      socket.write(
        `HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage}\r\n${rawHeaders(upRes.rawHeaders)}Connection: close\r\n\r\n`,
      );
      upRes.pipe(socket);
    });
    upstream.on("error", () => socket.destroy());
    socket.on("error", () => upstream.destroy());
    upstream.end();
  });

  return server;
}

function main() {
  const env = process.env;
  createAuthProxy({
    upstreamPort: Number(env.OD_PORT),
    publicOrigin: env.AMATI_PUBLIC_ORIGIN,
    sessionId: env.AMATI_SESSION_ID,
    grantPublicKey: env.AMATI_GRANT_PUBLIC_KEY,
  }).listen(Number(env.AMATI_PROXY_PORT), "0.0.0.0", () =>
    console.log(`[amati] auth proxy on ${env.AMATI_PROXY_PORT}`),
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
