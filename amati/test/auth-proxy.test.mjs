import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import http from "node:http";
import { after, before, test } from "node:test";
import { createAuthProxy, SESSION_COOKIE } from "../sandbox/auth-proxy.mjs";

const ORIGIN = "https://sb-design.vercel.run";
const SID = "sess-1";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const wrong = generateKeyPairSync("ed25519");
const PUBLIC_PEM = publicKey.export({ type: "spki", format: "pem" });

const b64 = (value) => Buffer.from(value).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);

/** Builds a grant exactly like the storefront does. */
function grant(overrides = {}, key = privateKey) {
  const claims = {
    aud: ORIGIN,
    sid: SID,
    exp: now() + 60,
    jti: randomBytes(16).toString("base64url"),
    ...overrides,
  };
  const payload = b64(JSON.stringify(claims));
  return `${payload}.${sign(null, Buffer.from(payload), key).toString("base64url")}`;
}

const seen = [];
let upstream;
let proxy;
let base;
let proxyPort;

function listen(server) {
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve(server.address().port)),
  );
}

before(async () => {
  upstream = http.createServer((req, res) => {
    const record = {
      method: req.method,
      url: req.url,
      host: req.headers.host,
      cookie: req.headers.cookie,
    };
    seen.push(record);
    req.resume();
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(record));
  });
  upstream.on("upgrade", (req, socket) => {
    seen.push({
      method: req.method,
      url: req.url,
      host: req.headers.host,
      cookie: req.headers.cookie,
    });
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    );
    socket.pipe(socket);
  });
  const upstreamPort = await listen(upstream);
  proxy = createAuthProxy({
    upstreamPort,
    publicOrigin: ORIGIN,
    sessionId: SID,
    grantPublicKey: PUBLIC_PEM,
  });
  proxyPort = await listen(proxy);
  base = `http://127.0.0.1:${proxyPort}`;
});

after(() => {
  proxy.closeAllConnections();
  upstream.closeAllConnections();
  proxy.close();
  upstream.close();
});

function enter(token) {
  return fetch(`${base}/__amati/enter?t=${encodeURIComponent(token)}`, { redirect: "manual" });
}

function upgrade(headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: "127.0.0.1",
      port: proxyPort,
      path: "/api/terminal",
      headers: { Connection: "Upgrade", Upgrade: "websocket", ...headers },
    });
    req.on("response", (res) => {
      res.resume();
      resolve({ status: res.statusCode });
    });
    req.on("upgrade", (res, socket) => resolve({ status: res.statusCode, socket }));
    req.on("error", reject);
    req.end();
  });
}

async function signIn() {
  const response = await enter(grant());
  assert.equal(response.status, 302);
  return response.headers.get("set-cookie").split(";")[0];
}

test("signed-out requests are refused and never reach Open Design", async () => {
  const before = seen.length;
  for (const [path, method] of [
    ["/", "GET"],
    ["/api/projects", "GET"],
    ["/api/projects", "POST"],
  ]) {
    const response = await fetch(base + path, { method });
    assert.equal(response.status, 401);
    assert.equal(response.headers.get("cache-control"), "no-store");
  }
  const refused = await upgrade();
  assert.equal(refused.status, 401);
  assert.equal(refused.socket, undefined);

  const forged = await fetch(`${base}/`, { headers: { cookie: `${SESSION_COOKIE}=forged` } });
  assert.equal(forged.status, 401);
  assert.equal((await upgrade({ cookie: `${SESSION_COOKIE}=forged` })).status, 401);
  assert.equal(seen.length, before);
});

test("the health check answers 204 without revealing anything", async () => {
  const response = await fetch(`${base}/__amati/health`);
  assert.equal(response.status, 204);
  assert.equal(await response.text(), "");
  assert.equal(response.headers.get("set-cookie"), null);
  assert.equal((await fetch(`${base}/`)).status, 401);

  const closed = http.createServer();
  const closedPort = await listen(closed);
  await new Promise((resolve) => closed.close(resolve));
  const dead = createAuthProxy({
    upstreamPort: closedPort,
    publicOrigin: ORIGIN,
    sessionId: SID,
    grantPublicKey: PUBLIC_PEM,
  });
  const deadPort = await listen(dead);
  try {
    const down = await fetch(`http://127.0.0.1:${deadPort}/__amati/health`);
    assert.equal(down.status, 503);
    assert.equal(await down.text(), "");
  } finally {
    dead.close();
  }
});

test("bad sign-in links are refused", async () => {
  const valid = grant();
  const [, validSig] = valid.split(".");
  const tampered = `${b64(JSON.stringify({ aud: ORIGIN, sid: SID, exp: now() + 600, jti: randomBytes(16).toString("base64url") }))}.${validSig}`;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const mid = valid.length - 40;
  const flipped = valid.slice(0, mid) + (valid[mid] === "A" ? "B" : "A") + valid.slice(mid + 1);
  // Same 64 signature bytes, but the last character's unused low bits are set.
  const reencoded = valid.slice(0, -1) + alphabet[alphabet.indexOf(valid.at(-1)) ^ 1];
  const cases = {
    expired: grant({ exp: now() - 1 }),
    "too long-lived": grant({ exp: now() + 3600 }),
    "wrong aud": grant({ aud: "https://other.vercel.run" }),
    "wrong sid": grant({ sid: "sess-other" }),
    tampered,
    "flipped signature": flipped,
    "re-encoded signature": reencoded,
    "wrong key": grant({}, wrong.privateKey),
    "t=abc": "abc",
  };
  for (const [name, token] of Object.entries(cases)) {
    const response = await enter(token);
    assert.equal(response.status, 401, name);
    assert.equal(response.headers.get("set-cookie"), null, name);
  }
  const missing = await fetch(`${base}/__amati/enter`, { redirect: "manual" });
  assert.equal(missing.status, 401);
  assert.equal(missing.headers.get("set-cookie"), null);
  const posted = await fetch(`${base}/__amati/enter?t=${encodeURIComponent(grant())}`, {
    method: "POST",
    redirect: "manual",
  });
  assert.equal(posted.status, 401);
  assert.equal(posted.headers.get("set-cookie"), null);
});

test("a sign-in link works once", async () => {
  const token = grant();
  const first = await enter(token);
  assert.equal(first.status, 302);
  assert.equal(first.headers.get("location"), "/");
  const second = await enter(token);
  assert.equal(second.status, 401);
  assert.equal(second.headers.get("set-cookie"), null);
});

test("a valid link sets the session cookie, then requests and WebSocket upgrades are proxied", async () => {
  const response = await enter(grant());
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "/");
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  const setCookie = response.headers.get("set-cookie");
  assert.match(
    setCookie,
    /^__Host-amati_od=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=28800$/,
  );
  assert.ok(!setCookie.includes("Domain="));
  const cookie = setCookie.split(";")[0];

  const proxied = await fetch(`${base}/api/projects?x=1`, {
    headers: { cookie: `other=1; ${cookie}` },
  });
  assert.equal(proxied.status, 200);
  const record = await proxied.json();
  assert.equal(record.url, "/api/projects?x=1");
  assert.equal(record.cookie, "other=1");
  assert.equal(record.host, `127.0.0.1:${proxyPort}`);

  const ws = await upgrade({ cookie: await signIn() });
  assert.equal(ws.status, 101);
  const echoed = new Promise((resolve) => ws.socket.once("data", (data) => resolve(String(data))));
  ws.socket.write("ping");
  assert.equal(await echoed, "ping");
  ws.socket.destroy();
});
