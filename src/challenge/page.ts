import { randomId } from '../utils/crypto.js'

/**
 * Self-contained challenge page (< 8 KB target).
 * Never reflects request data. Strict CSP with nonce. worker-src blob:.
 */
export function renderChallengePage(options: {
  challengeToken: string
  difficulty: number
  verifyPath: string
  returnPath: string
  insecureHttp: boolean
}): { html: string; headers: Record<string, string> } {
  const nonce = randomId(16)
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "style-src 'unsafe-inline'",
    "img-src 'none'",
    "connect-src 'self'",
    "worker-src blob:",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ')

  const httpNote = options.insecureHttp
    ? `<p class="warn">This page needs a secure context (HTTPS) for <code>crypto.subtle</code>. On plain HTTP, use localhost or enable HTTPS. Do not reload in a loop.</p>`
    : ''

  // Challenge token / paths are server-generated, not request-reflected attacker HTML.
  const tokenJson = JSON.stringify(options.challengeToken)
  const verifyJson = JSON.stringify(options.verifyPath)
  const returnJson = JSON.stringify(options.returnPath)
  const diffJson = JSON.stringify(options.difficulty)

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Checking your browser</title>
<style>
:root{--bg:#f6f7f9;--fg:#12141a;--muted:#5c6578;--accent:#1f6feb;--card:#fff;--warn:#8a5a00}
@media(prefers-color-scheme:dark){:root{--bg:#0e1116;--fg:#e6edf3;--muted:#9aa4b2;--accent:#58a6ff;--card:#161b22;--warn:#d4a72c}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,Segoe UI,sans-serif;background:radial-gradient(1200px 600px at 10% -10%,#c7d7ff33,transparent),var(--bg);color:var(--fg)}
main{width:min(28rem,92vw);padding:1.75rem;background:var(--card);border:1px solid #00000014;border-radius:12px}
h1{font-size:1.25rem;margin:0 0 .5rem}
p{margin:.5rem 0;color:var(--muted)}
.warn{color:var(--warn)}
progress{width:100%;height:.55rem;margin-top:1rem}
[aria-live]{min-height:1.5em}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style>
</head>
<body>
<main>
<h1>Just a moment</h1>
<p>Confirming this browser can run a short proof-of-work before continuing.</p>
${httpNote}
<p id="status" role="status" aria-live="polite">Starting check…</p>
<progress id="bar" max="100" value="0"></progress>
<p class="muted">Requires JavaScript and cookies. If either is blocked, enable them and open this page again once.</p>
</main>
<script nonce="${nonce}">
(() => {
  const token = ${tokenJson};
  const verifyPath = ${verifyJson};
  const returnPath = ${returnJson};
  const difficulty = ${diffJson};
  const status = document.getElementById('status');
  const bar = document.getElementById('bar');
  const set = (t, v) => { status.textContent = t; if (v != null) bar.value = v; };

  if (!window.isSecureContext && location.hostname !== 'localhost' && location.hostname !== '127.0.0.1') {
    set('Secure context required. Open this site over HTTPS (or localhost).', 0);
    return;
  }
  if (!window.crypto || !crypto.subtle) {
    set('Web Crypto is unavailable in this browser.', 0);
    return;
  }

  // Weak forgeable signals — recorded only, never block alone.
  const signals = {
    webdriver: !!(navigator.webdriver),
    screen: { w: screen.width, h: screen.height },
  };
  try {
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
    signals.webgl = !!gl;
  } catch (_) { signals.webgl = false; }

  const workerSrc = \`
    self.onmessage = async (e) => {
      const { salt, difficulty } = e.data;
      const enc = new TextEncoder();
      let nonce = 0;
      const toHex = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2,'0')).join('');
      const leadingBits = (hex) => {
        let bits = 0;
        for (const ch of hex) {
          const n = parseInt(ch, 16);
          if (n === 0) { bits += 4; continue; }
          if (n < 2) bits += 3; else if (n < 4) bits += 2; else if (n < 8) bits += 1;
          return bits;
        }
        return bits;
      };
      for (;;) {
        const n = nonce.toString(36);
        const dig = await crypto.subtle.digest('SHA-256', enc.encode(salt + ':' + n));
        if (leadingBits(toHex(dig)) >= difficulty) {
          self.postMessage({ nonce: n });
          return;
        }
        nonce++;
        if ((nonce & 1023) === 0) self.postMessage({ progress: true, nonce });
      }
    };
  \`;

  const parts = token.split('.');
  const salt = parts[2];
  const blob = new Blob([workerSrc], { type: 'application/javascript' });
  const url = URL.createObjectURL(blob);
  const worker = new Worker(url);
  set('Computing proof-of-work…', 5);
  worker.onmessage = async (ev) => {
    if (ev.data.progress) {
      bar.value = Math.min(90, Number(bar.value) + 1);
      return;
    }
    worker.terminate();
    URL.revokeObjectURL(url);
    set('Verifying…', 95);
    try {
      const res = await fetch(verifyPath, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'accept': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ token, nonce: ev.data.nonce, returnPath, signals }),
      });
      if (!res.ok) {
        set('Verification failed (' + res.status + '). Try once more manually.', 0);
        return;
      }
      const data = await res.json();
      set('Done. Continuing…', 100);
      location.replace(data.returnPath || returnPath || '/');
    } catch (err) {
      set('Could not reach verify endpoint. Check network/cookies and retry once.', 0);
    }
  };
  worker.onerror = () => set('Worker failed. Allow blob workers or try another browser.', 0);
  worker.postMessage({ salt, difficulty });
})();
</script>
</body>
</html>`

  return {
    html,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': csp,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    },
  }
}
