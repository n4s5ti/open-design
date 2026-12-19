# Amati Design service

AMATI admin → Design opens this service. AMATI decides who may enter and signs a one-time link (`/enter?t=…`). This service checks the link, keeps its own session and runs Open Design, built from this fork, in one persistent named Vercel Sandbox behind a sign-in proxy (`sandbox/auth-proxy.mjs`).

## Vercel project

- Root Directory `amati`. Production Branch: the branch AMATI should run (`amati-design-hosting`). Only production deploys touch the sandbox; previews answer "failed".
- Each production deploy builds Open Design at its own commit (`VERCEL_GIT_COMMIT_SHA`) on the next open. Pushing to the production branch is how a change reaches Admin → Design.
- AMATI's `DESIGN_SERVICE_ORIGIN` must equal `https://${VERCEL_PROJECT_PRODUCTION_URL}`, because links are bound to it (`aud`).

| Variable                    | What                                                                                                                       |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `AMATI_GRANT_PUBLIC_KEY`    | SPKI PEM public half of AMATI's `OPEN_DESIGN_GRANT_PRIVATE_KEY`. Checks AMATI's links.                                     |
| `SANDBOX_GRANT_PRIVATE_KEY` | Ed25519 PKCS#8 PEM, this service's own. Signs the proxy sign-in; only its public key enters the sandbox.                  |
| `DESIGN_SESSION_SECRET`     | 32 characters or more. Signs the `__Host-amati_design` session cookie (8 hours).                                           |
| `OPEN_DESIGN_SANDBOX_NAME`  | Sandbox name: letters, digits, `-` and `_`, up to 63 characters.                                                           |
| `AMATI_FRAME_ANCESTORS`     | Space-separated AMATI origins allowed to frame the service, e.g. `https://amatilife.com https://sandbox.amatilife.com`.    |

`VERCEL_ENV`, `VERCEL_PROJECT_PRODUCTION_URL`, `VERCEL_GIT_COMMIT_SHA` and the OIDC token come from Vercel.

## Lifecycle

- Image `vercel/sandbox/node:24`, 4 vCPU. The proxy owns port 7456, the only exposed port; Open Design listens on `127.0.0.1:7457`. Data lives in `/vercel/sandbox/open-design-data`, outside the source checkout.
- The first open after a new commit builds Open Design, which takes several minutes; the page shows "Starting Amati Design" meanwhile.
- A session lasts 30 minutes and is extended while the page is open (it asks every 5 minutes). Hobby caps a session at 45 minutes. One snapshot is kept and never expires, so projects persist.
- Telemetry is forced off in `app-config.json` on every start. Agent provider credentials are not set; each person configures their own in Open Design settings.

## Operations

- Logs: `sandbox exec <name> -- tail -n 200 /vercel/sandbox/.amati/boot.log`.
- A failed build is not retried by polling. Opening Design again or pressing Try again starts a fresh boot.
- Reset: `sandbox remove <name>`. This deletes every project too.
- Proxy changes and `SANDBOX_GRANT_PRIVATE_KEY` rotation take effect at the next boot: run `sandbox stop <name>` after rotating.
- Rotating AMATI's key: update `AMATI_GRANT_PUBLIC_KEY` here at the same time, or AMATI's links are refused.
- Tests: `node --test test/auth-proxy.test.mjs test/sandbox.test.mjs test/routes.test.mjs`.
