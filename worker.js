/**
 * briocore-files — Cloudflare Worker
 * ----------------------------------------------------------------------------
 * The gatekeeper between BrioCore (core.brioelevators.com) and the private R2
 * bucket "briocore". Project Payments stores its PI / invoice files and
 * payment screenshots here.
 *
 *   PUT  /upload?folder=payments&name=<file name>   body = the file
 *        -> { key, url, name, type, size }
 *   GET  /f/<key>                                    -> the file
 *   GET  /                                           -> "ok" (health check)
 *
 * Every upload and every download needs the person's BrioCore sign-in
 * (Firebase ID token in "Authorization: Bearer ..."). The Worker:
 *   1. checks the token's signature with Google's public keys, and that it was
 *      issued for the BrioCore Firebase project and has not expired;
 *   2. reads that person's BrioCore user record (with their own sign-in) and
 *      allows only the same people Firebase Storage allows today for payment
 *      files: the main admin, co-admins, Management, and anyone with the
 *      Project Payments right — never pending, rejected or resigned users.
 *
 * No delete and no listing: files cannot be removed or browsed through here.
 * The bucket stays private; there are no access keys anywhere — the Worker
 * reaches the bucket through its R2 binding (FILES).
 *
 * Settings (Worker → Settings → Variables and Secrets, all plain text):
 *   FIREBASE_PROJECT_ID  briocore-d8383
 *   ALLOWED_ORIGINS      https://core.brioelevators.com,https://briocore-d8383.web.app
 *   PRIMARY_ADMIN        sayeed@brioelevators.com
 * Binding (Worker → Settings → Bindings → R2 bucket):
 *   FILES  ->  briocore
 */

const FOLDERS = ['payments'];                 // only Project Payments for now
const MAX_BYTES = 15 * 1024 * 1024;           // 15 MB, as in BrioCore today
const TYPES = /^(image\/(jpeg|png|webp|gif)|application\/pdf)$/;
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

let jwksCache = { keys: null, until: 0 };
const permCache = new Map();                  // uid -> { ok, until }

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin') || '';
    const allowed = String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
    const cors = allowed.includes(origin) ? {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET, PUT, OPTIONS',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Expose-Headers': 'Content-Disposition',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin'
    } : { 'Vary': 'Origin' };

    if (request.method === 'OPTIONS') return new Response(null, { status: allowed.includes(origin) ? 204 : 403, headers: cors });

    const url = new URL(request.url);
    try {
      if (request.method === 'GET' && url.pathname === '/') return text('ok', 200, cors);

      // A browser page from anywhere else may not use this Worker
      if (origin && !allowed.includes(origin)) return json({ error: 'Origin not allowed' }, 403, cors);

      const user = await authenticate(request, env);
      if (!user) return json({ error: 'Sign in to BrioCore again.' }, 401, cors);
      if (!(await mayUsePayments(user, env))) return json({ error: 'You do not have Project Payments access.' }, 403, cors);

      if (request.method === 'PUT' && url.pathname === '/upload') return await upload(request, env, url, user, cors);
      if (request.method === 'GET' && url.pathname.startsWith('/f/')) return await download(env, url, cors);
      return json({ error: 'Not found' }, 404, cors);
    } catch (e) {
      console.error('[briocore-files]', e && (e.stack || e.message || e));
      return json({ error: 'Server error' }, 500, cors);
    }
  }
};

/* ── Upload ─────────────────────────────────────────────────────────────── */
async function upload(request, env, url, user, cors) {
  const folder = url.searchParams.get('folder') || '';
  if (!FOLDERS.includes(folder)) return json({ error: 'Folder not allowed' }, 400, cors);

  const type = String(request.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
  if (!TYPES.test(type)) return json({ error: 'Only images (JPG, PNG, WEBP, GIF) or PDF files' }, 415, cors);

  const declared = Number(request.headers.get('Content-Length') || 0);
  if (declared > MAX_BYTES) return json({ error: 'File too large (max 15 MB)' }, 413, cors);
  const body = await request.arrayBuffer();
  if (!body.byteLength) return json({ error: 'Empty file' }, 400, cors);
  if (body.byteLength > MAX_BYTES) return json({ error: 'File too large (max 15 MB)' }, 413, cors);
  if (!looksLike(type, new Uint8Array(body, 0, Math.min(16, body.byteLength))))
    return json({ error: 'The file content does not match its type' }, 415, cors);

  const name = safeName(url.searchParams.get('name') || ('upload' + (type === 'application/pdf' ? '.pdf' : '.jpg')));
  const d = new Date();
  const ym = d.getUTCFullYear() + '-' + String(d.getUTCMonth() + 1).padStart(2, '0');
  const rand = [...crypto.getRandomValues(new Uint8Array(6))].map(b => b.toString(16).padStart(2, '0')).join('');
  const key = `${folder}/${ym}/${user.uid}/${Date.now()}-${rand}-${name}`;

  await env.FILES.put(key, body, {
    httpMetadata: { contentType: type },
    customMetadata: { uid: user.uid, email: user.email || '', name, uploadedAt: d.toISOString() }
  });
  const base = url.origin;
  return json({ key, url: `${base}/f/${encodeURIComponent(key)}`, name, type, size: body.byteLength }, 200, cors);
}

/* ── Download ───────────────────────────────────────────────────────────── */
async function download(env, url, cors) {
  let key;
  try { key = decodeURIComponent(url.pathname.slice(3)); } catch (e) { return json({ error: 'Bad file link' }, 400, cors); }
  if (!key || key.includes('..') || !FOLDERS.some(f => key.startsWith(f + '/'))) return json({ error: 'Not found' }, 404, cors);
  const obj = await env.FILES.get(key);
  if (!obj) return json({ error: 'File not found' }, 404, cors);
  const type = (obj.httpMetadata && obj.httpMetadata.contentType) || 'application/octet-stream';
  const name = (obj.customMetadata && obj.customMetadata.name) || key.split('/').pop();
  return new Response(obj.body, {
    status: 200,
    headers: Object.assign({}, cors, {
      'Content-Type': TYPES.test(type) ? type : 'application/octet-stream',
      'Content-Disposition': `inline; filename="${name.replace(/"/g, '')}"`,
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox"
    })
  });
}

/* ── Who is asking: verify the Firebase sign-in ─────────────────────────── */
async function authenticate(request, env) {
  const h = request.headers.get('Authorization') || '';
  const m = h.match(/^Bearer\s+([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)$/);
  if (!m) return null;
  const token = m[1];
  const [h64, p64, s64] = token.split('.');
  let head, claims;
  try { head = JSON.parse(b64text(h64)); claims = JSON.parse(b64text(p64)); } catch (e) { return null; }
  if (head.alg !== 'RS256' || !head.kid) return null;

  const project = env.FIREBASE_PROJECT_ID;
  const now = Math.floor(Date.now() / 1000);
  if (claims.aud !== project) return null;
  if (claims.iss !== 'https://securetoken.google.com/' + project) return null;
  if (!claims.sub || typeof claims.sub !== 'string' || claims.sub.length > 128) return null;
  if (!(claims.exp > now) || !(claims.iat <= now + 300) || (claims.auth_time && claims.auth_time > now + 300)) return null;

  const jwk = await googleKey(head.kid);
  if (!jwk) return null;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64bytes(s64), new TextEncoder().encode(h64 + '.' + p64));
  if (!ok) return null;
  return { uid: claims.sub, email: claims.email || '', emailVerified: claims.email_verified === true, token };
}

async function googleKey(kid) {
  const now = Date.now();
  if (!jwksCache.keys || now > jwksCache.until || !jwksCache.keys.some(k => k.kid === kid)) {
    const r = await fetch(JWKS_URL);
    if (!r.ok) return null;
    const data = await r.json();
    const maxAge = Number((String(r.headers.get('Cache-Control') || '').match(/max-age=(\d+)/) || [])[1] || 3600);
    jwksCache = { keys: data.keys || [], until: now + Math.min(maxAge, 6 * 3600) * 1000 };
  }
  return jwksCache.keys.find(k => k.kid === kid) || null;
}

/* ── May this person use Project Payments files? ────────────────────────
   Same rule as BrioCore's Firebase Storage rule for uploads/payments. */
async function mayUsePayments(user, env) {
  if (user.emailVerified && user.email && user.email === env.PRIMARY_ADMIN) return true;
  const hit = permCache.get(user.uid);
  if (hit && hit.until > Date.now()) return hit.ok;

  const project = env.FIREBASE_PROJECT_ID;
  const r = await fetch(`https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents/users/${encodeURIComponent(user.uid)}`,
    { headers: { Authorization: 'Bearer ' + user.token } });
  let ok = false;
  if (r.ok) {
    const f = ((await r.json()).fields) || {};
    const str = k => (f[k] && f[k].stringValue) || '';
    const bool = k => !!(f[k] && f[k].booleanValue === true);
    const perms = (f.permissions && f.permissions.mapValue && f.permissions.mapValue.fields) || {};
    const status = str('status');
    const dept = str('department');
    const blocked = ['pending', 'rejected', 'resigned'].includes(status);
    const isAdmin = bool('isAdmin') && !blocked;
    const member = isAdmin || dept === 'Management' || ['', 'approved', 'access_done'].includes(status);
    ok = member && (dept === 'Management' || isAdmin || (perms.project_payments && perms.project_payments.booleanValue === true));
  }
  permCache.set(user.uid, { ok, until: Date.now() + 60 * 1000 });   // re-checked every minute
  return ok;
}

/* ── Helpers ────────────────────────────────────────────────────────────── */
function looksLike(type, b) {
  if (type === 'application/pdf') return b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46;        // %PDF
  if (type === 'image/jpeg') return b[0] === 0xFF && b[1] === 0xD8;
  if (type === 'image/png') return b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47;
  if (type === 'image/gif') return b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46;
  if (type === 'image/webp') return b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45;
  return false;
}
function safeName(n) {
  n = String(n).normalize('NFKD').replace(/[^\w.\- ]+/g, '').replace(/\s+/g, '_').replace(/^\.+/, '');
  return (n || 'file').slice(-80);
}
function b64bytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
  const bin = atob(s); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64text(s) { return new TextDecoder().decode(b64bytes(s)); }
function json(obj, status, headers) {
  return new Response(JSON.stringify(obj), { status, headers: Object.assign({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, headers || {}) });
}
function text(t, status, headers) { return new Response(t, { status, headers: Object.assign({ 'Content-Type': 'text/plain' }, headers || {}) }); }
