import { next } from '@vercel/functions';

const COOKIE_NAME = 'fg_session';

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  return atob(padded);
}

async function validSession(token, secret) {
  try {
    const parts = token.split('.');
    if (parts.length !== 2) return false;

    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );

    const signature = Uint8Array.from(decodeBase64Url(parts[1]), c => c.charCodeAt(0));
    const data = new TextEncoder().encode(parts[0]);
    const signatureIsValid = await crypto.subtle.verify('HMAC', key, signature, data);
    if (!signatureIsValid) return false;

    const payload = JSON.parse(decodeBase64Url(parts[0]));
    return Number.isFinite(payload.exp) && payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function loginPage() {
  return `<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>Masuk — Finansial Gua</title>
  <style>
    *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f1f5f9;color:#0f172a;font-family:Arial,sans-serif}
    .card{width:100%;max-width:390px;background:white;padding:30px;border:1px solid #e2e8f0;border-radius:22px;box-shadow:0 12px 35px #0f172a12}
    .logo{width:46px;height:46px;display:grid;place-items:center;border-radius:14px;background:#059669;color:white;font-size:23px;font-weight:800}
    h1{font-size:22px;margin:18px 0 6px}p{font-size:13px;color:#64748b;line-height:1.5;margin:0 0 22px}
    label{display:block;font-size:12px;font-weight:700;margin-bottom:8px}
    input{width:100%;padding:13px 14px;border:1px solid #cbd5e1;border-radius:11px;font-size:15px;outline:none}
    input:focus{border-color:#059669;box-shadow:0 0 0 3px #05966920}
    button{width:100%;margin-top:14px;padding:13px;border:0;border-radius:11px;background:#059669;color:white;font-size:14px;font-weight:700;cursor:pointer}
    button:disabled{opacity:.65;cursor:wait}.error{min-height:18px;margin-top:12px;color:#e11d48;font-size:12px}
    .foot{margin-top:18px;text-align:center;font-size:11px;color:#94a3b8}
  </style>
</head>
<body>
  <main class="card">
    <div class="logo">F</div>
    <h1>Finansial Gua</h1>
    <p>Masukkan password untuk membuka catatan keuangan pribadimu.</p>
    <form id="loginForm">
      <label for="password">PASSWORD</label>
      <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Masukkan password" required autofocus>
      <button id="submitBtn" type="submit">Masuk</button>
      <div id="error" class="error" role="alert"></div>
    </form>
    <div class="foot">Akses pribadi · Finansial Gua</div>
  </main>
  <script>
    const form = document.getElementById('loginForm');
    const button = document.getElementById('submitBtn');
    const error = document.getElementById('error');
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      error.textContent = '';
      button.disabled = true;
      button.textContent = 'Memeriksa...';
      try {
        const response = await fetch('/api/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password: document.getElementById('password').value })
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || 'Password salah.');
        location.reload();
      } catch (err) {
        error.textContent = err.message || 'Gagal masuk. Coba lagi.';
      } finally {
        button.disabled = false;
        button.textContent = 'Masuk';
      }
    });
  </script>
</body>
</html>`;
}

export const config = {
  runtime: 'edge',
  matcher: ['/((?!api/auth).*)'],
};

export default async function middleware(request) {
  const secret = process.env.SESSION_SECRET;
  if (!secret || secret.length < 32) {
    return new Response('Konfigurasi SESSION_SECRET belum benar. Atur Environment Variable di Vercel.', {
      status: 503,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }

  const cookieHeader = request.headers.get('cookie') || '';
  const sessionCookie = cookieHeader.split(';').map(v => v.trim()).find(v => v.startsWith(COOKIE_NAME + '='));
  const token = sessionCookie ? sessionCookie.slice(COOKIE_NAME.length + 1) : '';

  if (token && await validSession(token, secret)) {
    return next();
  }

  return new Response(loginPage(), {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, private',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
    },
  });
}
