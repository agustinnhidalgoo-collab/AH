// API del hub AH. Solo responde con una sesión iniciada con la contraseña del hub.
// Variable necesaria en Pages (tipo Secret): HUB_PASSWORD, de 10 caracteres o más.
// Binding necesario: base D1 con el nombre DB.

const COLS = new Set(['contents', 'clients', 'quotes', 'projects', 'tasks', 'payments', 'expenses', 'hours', 'metrics', 'goals', 'ideas', 'resources', 'services', 'config']);
const MAX_BODY = 500_000;
const SESSION_DAYS = 30;
const MAX_FAILS = 8; // intentos fallidos permitidos por IP...
const FAIL_WINDOW = 15 * 60; // ...en 15 minutos
const COOKIE = 'ah_session';

const enc = new TextEncoder();
const json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra },
});
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
const sign = async (password, exp) => b64url(await hmac(password, 'ah-session:' + exp));

function readCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return '';
}
const cookie = (value, maxAge) => `${COOKIE}=${value}; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;

async function validSession(request, password) {
  const [exp, sig] = readCookie(request, COOKIE).split('.');
  if (!exp || !sig || !(Number(exp) > Date.now() / 1000)) return false;
  return sameBytes(enc.encode(sig), enc.encode(await sign(password, exp)));
}

let tablesReady = false;
async function ensureTables(db) {
  if (tablesReady) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS docs (col TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (col, id))'),
    db.prepare('CREATE TABLE IF NOT EXISTS login_fails (ip TEXT PRIMARY KEY, n INTEGER NOT NULL, first_at INTEGER NOT NULL)'),
  ]);
  tablesReady = true;
}

async function login(request, env, password) {
  const ip = request.headers.get('cf-connecting-ip') || 'desconocida';
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT n, first_at FROM login_fails WHERE ip = ?1').bind(ip).first();
  const recent = row && now - row.first_at < FAIL_WINDOW;
  if (recent && row.n >= MAX_FAILS) return json({ error: 'Demasiados intentos. Probá de nuevo en 15 minutos.' }, 429);

  let given = '';
  try { given = String((await request.json()).password || ''); } catch { /* cuerpo inválido = contraseña vacía */ }
  const ok = sameBytes(await hmac('ah-login', given), await hmac('ah-login', password));
  if (!ok) {
    await env.DB.prepare(recent
      ? 'UPDATE login_fails SET n = n + 1 WHERE ip = ?1'
      : 'INSERT INTO login_fails (ip, n, first_at) VALUES (?1, 1, ?2) ON CONFLICT(ip) DO UPDATE SET n = 1, first_at = ?2')
      .bind(ip, now).run();
    return json({ error: 'Contraseña incorrecta.' }, 401);
  }
  await env.DB.prepare('DELETE FROM login_fails WHERE ip = ?1').bind(ip).run();
  const exp = now + SESSION_DAYS * 86400;
  return json({ ok: true }, 200, { 'set-cookie': cookie(`${exp}.${await sign(password, exp)}`, SESSION_DAYS * 86400) });
}

export async function onRequest({ request, env, params }) {
  const password = String(env.HUB_PASSWORD || '');
  if (password.length < 10) return json({ error: 'Falta configurar HUB_PASSWORD (10 caracteres o más) en Cloudflare Pages.' }, 500);
  if (!env.DB) return json({ error: 'Falta vincular la base D1 con el nombre DB.' }, 500);
  await ensureTables(env.DB);

  const path = [].concat(params.path || []);
  const method = request.method;

  // Todo lo que no sea lectura exige el encabezado propio de la página (bloquea envíos desde otros sitios).
  if (method !== 'GET' && request.headers.get('x-ah') !== '1') return json({ error: 'Solicitud no permitida.' }, 403);

  if (path[0] === 'login' && method === 'POST') return login(request, env, password);
  if (path[0] === 'logout' && method === 'POST') return json({ ok: true }, 200, { 'set-cookie': cookie('', 0) });

  if (!(await validSession(request, password))) return json({ error: 'Iniciá sesión para continuar.' }, 401);

  if (path[0] === 'me' && method === 'GET') return json({ user: 'AH' });

  if (path[0] === 'all' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT col, id, data FROM docs').all();
    const out = {};
    for (const r of results) (out[r.col] ??= []).push({ id: r.id, data: JSON.parse(r.data) });
    return json(out);
  }

  const [col, rawId] = path;
  const id = rawId ? decodeURIComponent(rawId) : '';
  if (path.length !== 2 || !COLS.has(col) || !id || id.length > 200) return json({ error: 'Ruta inválida.' }, 400);

  if (method === 'PUT') {
    const body = await request.text();
    if (body.length > MAX_BODY) return json({ error: 'El registro es demasiado grande.' }, 413);
    let data;
    try { data = JSON.parse(body); } catch { return json({ error: 'JSON inválido.' }, 400); }
    if (!data || typeof data !== 'object' || Array.isArray(data)) return json({ error: 'Registro inválido.' }, 400);
    await env.DB.prepare('INSERT INTO docs (col, id, data, updated_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(col, id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at')
      .bind(col, id, JSON.stringify(data), new Date().toISOString()).run();
    return json({ ok: true });
  }
  if (method === 'DELETE') {
    await env.DB.prepare('DELETE FROM docs WHERE col = ?1 AND id = ?2').bind(col, id).run();
    return json({ ok: true });
  }
  return json({ error: 'Método no permitido.' }, 405);
}
