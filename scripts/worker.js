import { routeAi } from './ai-routes.js';

const CLIENT_ID = '960791252980-k9lv04h54bmm7vo3vjl9p48abp64gedp.apps.googleusercontent.com';
const ALLOWED_EMAIL = 'reemkhmasalha@gmail.com';
const SESSION = '__Host-photo_touch_session';
const OAUTH_STATE = '__Host-photo_touch_oauth';
const SESSION_TTL = 7 * 24 * 60 * 60;
const enc = new TextEncoder();

const b64 = (bytes) => {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
};
const unb64 = (s) => {
  const raw = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
};
const random = (n = 32) => b64(crypto.getRandomValues(new Uint8Array(n)));

async function signature(value, secret) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(value))));
}
function equal(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function seal(data, secret) {
  const body = b64(enc.encode(JSON.stringify(data)));
  return body + '.' + await signature(body, secret);
}
async function openSeal(value, secret) {
  const [body, sig, extra] = (value || '').split('.');
  if (!body || !sig || extra !== undefined || !equal(sig, await signature(body, secret))) return null;
  try { return JSON.parse(new TextDecoder().decode(unb64(body))); } catch { return null; }
}
function getCookie(request, name) {
  for (const part of (request.headers.get('Cookie') || '').split(';')) {
    const i = part.indexOf('=');
    if (i >= 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}
const setCookie = (name, value, age) => `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
function go(location, cookies = []) {
  const headers = new Headers({ Location: location, 'Cache-Control': 'no-store' });
  cookies.forEach((v) => headers.append('Set-Cookie', v));
  return new Response(null, { status: 302, headers });
}
function loginPage(error = '') {
  const message = error === 'not_allowed'
    ? 'This Google account is not authorized to use PhotoTouch.'
    : error ? 'Sign-in could not be completed. Please try again.'
      : 'Sign in with your Google account to open your private photo editor.';
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>Sign in · PhotoTouch</title><style>
  *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#101015;color:#f5f4f7;font:16px/1.5 system-ui,sans-serif}
  main{width:min(100%,420px);padding:40px;border:1px solid #30303a;border-radius:22px;background:#191920;text-align:center;box-shadow:0 24px 80px #0006}
  h1{margin:0 0 10px;font-size:28px}p{margin:0 0 28px;color:#aaa8b5}a{display:flex;justify-content:center;gap:12px;padding:13px 18px;border-radius:12px;background:#f5f4f7;color:#18181d;text-decoration:none;font-weight:650}
  </style></head><body><main><h1>PhotoTouch</h1><p>${message}</p><a href="/auth/login">Continue with Google</a></main></body></html>`;
  return new Response(html, { headers: {
    'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
  }});
}
async function userFor(request, env) {
  if (!env.SESSION_SECRET) return null;
  const data = await openSeal(getCookie(request, SESSION), env.SESSION_SECRET);
  return data?.email === ALLOWED_EMAIL && Number.isFinite(data.exp) && data.exp > Date.now() ? data : null;
}
async function login(request, env) {
  if (!env.SESSION_SECRET || !env.GOOGLE_CLIENT_SECRET) return new Response('Worker secrets GOOGLE_CLIENT_SECRET and SESSION_SECRET are required.', { status: 503 });
  const origin = new URL(request.url).origin;
  const state = random();
  const verifier = random(48);
  const challenge = b64(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(verifier))));
  const signed = await seal({ state, verifier, exp: Date.now() + 300000 }, env.SESSION_SECRET);
  const query = new URLSearchParams({
    client_id: CLIENT_ID, redirect_uri: origin + '/auth/callback', response_type: 'code',
    scope: 'openid email profile', state, code_challenge: challenge,
    code_challenge_method: 'S256', prompt: 'select_account',
  });
  return go('https://accounts.google.com/o/oauth2/v2/auth?' + query, [setCookie(OAUTH_STATE, signed, 300)]);
}
async function callback(request, env) {
  const url = new URL(request.url);
  const clear = setCookie(OAUTH_STATE, '', 0);
  if (url.searchParams.has('error')) return go('/login?error=failed', [clear]);
  const data = env.SESSION_SECRET ? await openSeal(getCookie(request, OAUTH_STATE), env.SESSION_SECRET) : null;
  const state = url.searchParams.get('state') || '';
  const code = url.searchParams.get('code') || '';
  if (!data || data.exp <= Date.now() || !equal(data.state, state) || !code || !env.GOOGLE_CLIENT_SECRET) {
    return go('/login?error=failed', [clear]);
  }
  try {
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code, client_id: CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET,
        redirect_uri: url.origin + '/auth/callback', grant_type: 'authorization_code',
        code_verifier: data.verifier,
      }),
    });
    if (!tokenRes.ok) throw new Error('OAuth token exchange failed');
    const tokens = await tokenRes.json();
    if (!tokens.access_token) throw new Error('No access token');
    const profileRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
      headers: { Authorization: 'Bearer ' + tokens.access_token },
    });
    if (!profileRes.ok) throw new Error('Google profile lookup failed');
    const profile = await profileRes.json();
    const email = String(profile.email || '').trim().toLowerCase();
    if (email !== ALLOWED_EMAIL || profile.email_verified !== true) {
      return go('/login?error=not_allowed', [clear, setCookie(SESSION, '', 0)]);
    }
    const session = await seal({ email, exp: Date.now() + SESSION_TTL * 1000 }, env.SESSION_SECRET);
    return go('/', [clear, setCookie(SESSION, session, SESSION_TTL)]);
  } catch {
    return go('/login?error=failed', [clear]);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (path === '/auth/login' && request.method === 'GET') return login(request, env);
    if (path === '/auth/callback' && request.method === 'GET') return callback(request, env);
    if (path === '/auth/logout' && request.method === 'POST') {
      return go('/login', [setCookie(SESSION, '', 0), setCookie(OAUTH_STATE, '', 0)]);
    }

    const user = await userFor(request, env);
    if (!user) {
      if (path.startsWith('/api/')) return Response.json({ error: 'Authentication required.' }, { status: 401, headers: { 'Cache-Control': 'no-store' } });
      return loginPage(url.searchParams.get('error') || '');
    }
    if (path === '/auth/me') return Response.json({ email: user.email }, { headers: { 'Cache-Control': 'no-store' } });
    if (path.startsWith('/api/ai/')) return routeAi(request, env, { animeAvailable: () => true, hosted: true });
    if (path === '/auth/logout') return new Response('Method not allowed', { status: 405 });
    return env.ASSETS.fetch(request);
  },
};
