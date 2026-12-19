import { randomBytes } from 'node:crypto';

// The page AMATI frames: a "Starting Amati Design" screen that drives
// POST /api/open until the sandbox answers, then swaps itself for a nested
// full-viewport iframe on the sandbox's sign-in link. No framework.

const ORIGIN_PATTERN = /^https:\/\/[a-z0-9.-]+(:\d+)?$/i;

/** AMATI origins allowed to frame the shell (env, space-separated); anything malformed is dropped. */
export function frameAncestors(raw = process.env.AMATI_FRAME_ANCESTORS) {
  const origins = String(raw ?? '')
    .split(/\s+/)
    .filter((origin) => ORIGIN_PATTERN.test(origin));
  return ["'self'", ...origins].join(' ');
}

const STYLE = `
html,body{margin:0;height:100%;background:#0f1012;color:#e8e8ea;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
#root{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;text-align:center}
#root iframe{position:absolute;inset:0;width:100%;height:100%;border:0}
.card{max-width:26rem;padding:2rem}
h1{margin:0 0 .5rem;font-size:1.25rem;font-weight:600}
p{margin:0;color:#a1a1a8}
.spin{width:2rem;height:2rem;margin:0 auto 1.25rem;border:3px solid #2e2f34;border-top-color:#e8e8ea;border-radius:50%;animation:spin 1s linear infinite}
button{margin-top:1.25rem;padding:.5rem 1.1rem;border:1px solid #3a3b41;border-radius:.5rem;background:#1b1c20;color:inherit;font:inherit;cursor:pointer}
button:hover{background:#24252a}
@keyframes spin{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.spin{animation-duration:4s}}
`;

const SCRIPT = `
const root = document.getElementById('root');
const POLL_MS = 5000;
const GIVE_UP_MS = 20 * 60 * 1000;
const KEEP_ALIVE_MS = 5 * 60 * 1000;
let run = 0;

function card(title, text, retry) {
  root.replaceChildren();
  const box = document.createElement('div');
  box.className = 'card';
  if (!retry) {
    const spin = document.createElement('div');
    spin.className = 'spin';
    box.append(spin);
  }
  const h = document.createElement('h1');
  h.textContent = title;
  const p = document.createElement('p');
  p.textContent = text;
  box.append(h, p);
  if (retry) {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = 'Try again';
    button.addEventListener('click', () => start(true));
    box.append(button);
  }
  root.append(box);
}

async function open(retry) {
  try {
    const response = await fetch('/api/open', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ retry }),
    });
    const body = await response.json();
    return body && typeof body.status === 'string' ? body : { status: 'failed' };
  } catch {
    return { status: 'failed' };
  }
}

function show(url) {
  root.replaceChildren();
  const frame = document.createElement('iframe');
  frame.setAttribute('allow', 'clipboard-read; clipboard-write; fullscreen');
  frame.setAttribute('allowfullscreen', '');
  frame.title = 'Amati Design';
  frame.src = url;
  root.append(frame);
}

async function start(retry) {
  const mine = ++run;
  const deadline = Date.now() + GIVE_UP_MS;
  card('Starting Amati Design', 'This can take a few minutes after a long break.', false);
  let first = true;
  for (;;) {
    const state = await open(first && retry);
    first = false;
    if (mine !== run) return;
    if (state.status === 'ready' && typeof state.url === 'string') {
      show(state.url);
      keepAlive(mine);
      return;
    }
    if (state.status === 'failed') {
      card('Amati Design did not start', 'Something went wrong while starting it.', true);
      return;
    }
    if (Date.now() >= deadline) {
      card('Amati Design is taking too long', 'It has not come up yet.', true);
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, POLL_MS));
    if (mine !== run) return;
  }
}

function keepAlive(mine) {
  const timer = setInterval(() => {
    if (mine !== run) clearInterval(timer);
    else void open(false);
  }, KEEP_ALIVE_MS);
}

start(false);
`;

/** The shell page and its Content-Security-Policy, with a fresh nonce for the inline script and style. */
export function renderShell() {
  const nonce = randomBytes(16).toString('base64');
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Amati Design</title>
<style nonce="${nonce}">${STYLE}</style>
</head>
<body>
<div id="root"></div>
<script nonce="${nonce}">${SCRIPT}</script>
</body>
</html>
`;
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    'frame-src https:',
    "base-uri 'none'",
    "form-action 'none'",
    `frame-ancestors ${frameAncestors()}`,
  ].join('; ');
  return { html, csp };
}
