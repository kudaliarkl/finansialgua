import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

const COOKIE_NAME = 'fg_session';
const SESSION_SECONDS = 7 * 24 * 60 * 60;

function safeEqual(left, right) {
  const a = createHash('sha256').update(String(left)).digest();
  const b = createHash('sha256').update(String(right)).digest();
  return timingSafeEqual(a, b);
}

function sign(payload, secret) {
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = createHmac('sha256', secret).update(encoded).digest('base64url');
  return encoded + '.' + signature;
}

export default function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method tidak diizinkan.' });
  }

  const appPassword = process.env.APP_PASSWORD;
  const sessionSecret = process.env.SESSION_SECRET;

  if (!appPassword || !sessionSecret || sessionSecret.length < 32) {
    return res.status(503).json({ error: 'Password aplikasi belum dikonfigurasi di Vercel.' });
  }

  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!password || password.length > 1024 || !safeEqual(password, appPassword)) {
    return res.status(401).json({ error: 'Password salah. Coba lagi.' });
  }

  const now = Math.floor(Date.now() / 1000);
  const token = sign({ iat: now, exp: now + SESSION_SECONDS }, sessionSecret);

  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_SECONDS}`);
  return res.status(200).json({ ok: true });
}
