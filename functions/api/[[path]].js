// API del hub AH. Cada persona entra con su usuario y contraseña.
// Binding necesario: base D1 con el nombre DB. No hace falta ninguna variable:
//   la primera persona que entra crea su usuario y queda como administrador,
//   y la clave que firma las sesiones se genera sola y se guarda en la base.
// Opcional: HUB_PASSWORD (Secret) exige esa clave para crear el primer usuario.

const COLS = new Set(['contents', 'clients', 'quotes', 'projects', 'tasks', 'payments', 'expenses', 'hours', 'metrics', 'goals', 'ideas', 'resources', 'services', 'config']);
const MAX_BODY = 1_800_000; // D1 acepta filas de hasta 2 MB (un carrusel de 10 fotos entra)
const SESSION_DAYS = 30;
const MAX_FAILS = 8; // intentos fallidos permitidos por IP...
const FAIL_WINDOW = 15 * 60; // ...en 15 minutos
const PBKDF2_ITER = 100_000; // el máximo que acepta Cloudflare Workers
const COOKIE = 'ah_session';
const USER_RE = /^[a-z0-9._-]{2,32}$/;
const ROLES = new Set(['admin', 'member']);
const AVATAR_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;
const MAX_AVATAR = 150_000;
const MAX_MEDIA = 900_000; // una imagen en base64; cada imagen va en su propia fila
const MEDIA_RE = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/;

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
const sameText = async (a, b) => sameBytes(await hmac('ah-compare', a), await hmac('ah-compare', b));

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: PBKDF2_ITER }, key, 256);
  return b64url(bits);
}
const newSalt = () => b64url(crypto.getRandomValues(new Uint8Array(16)));

function readCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return '';
}
const cookie = (value, maxAge) => `${COOKIE}=${value}; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
// La firma incluye la sal del usuario: cambiar la contraseña o borrar el usuario cierra sus sesiones.
const sign = async (secret, user, exp, salt) => b64url(await hmac(secret, `ah-session:${user}:${exp}:${salt}`));

async function sessionCookie(secret, user) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400;
  return cookie(`${user.username}~${exp}~${await sign(secret, user.username, exp, user.salt)}`, SESSION_DAYS * 86400);
}

async function currentUser(request, env, secret) {
  const [username, exp, sig] = readCookie(request, COOKIE).split('~');
  if (!username || !sig || !(Number(exp) > Date.now() / 1000)) return null;
  const user = await env.DB.prepare('SELECT username, salt, role, avatar FROM users WHERE username = ?1').bind(username).first();
  if (!user) return null;
  return sameBytes(enc.encode(sig), enc.encode(await sign(secret, username, exp, user.salt))) ? user : null;
}

const ready = new WeakSet();
async function ensureTables(db) {
  if (ready.has(db)) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS docs (col TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (col, id))'),
    db.prepare('CREATE TABLE IF NOT EXISTS login_fails (ip TEXT PRIMARY KEY, n INTEGER NOT NULL, first_at INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS media (id TEXT PRIMARY KEY, type TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL)'),
  ]);
  // Columna agregada después: en bases viejas se suma sola (si ya existe, el error se ignora).
  try { await db.prepare('ALTER TABLE users ADD COLUMN avatar TEXT').run(); } catch { /* ya existe */ }
  ready.add(db);
}

const secrets = new WeakMap();
async function sessionSecret(db) {
  if (secrets.has(db)) return secrets.get(db);
  await db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)').bind('session_secret', b64url(crypto.getRandomValues(new Uint8Array(32)))).run();
  const value = (await db.prepare('SELECT value FROM settings WHERE key = ?1').bind('session_secret').first()).value;
  secrets.set(db, value);
  return value;
}

const readBody = async (request) => { try { const b = await request.json(); return b && typeof b === 'object' ? b : {}; } catch { return {}; } };
const cleanUser = (v) => String(v || '').trim().toLowerCase();
const checkPassword = (p) => (p.length < 8 ? 'La contraseña tiene que tener 8 caracteres o más.' : p.length > 200 ? 'La contraseña es demasiado larga.' : '');
const userCount = async (db) => (await db.prepare('SELECT COUNT(*) AS n FROM users').first()).n;

async function tooManyFails(env, ip) {
  const row = await env.DB.prepare('SELECT n, first_at FROM login_fails WHERE ip = ?1').bind(ip).first();
  const recent = !!row && Math.floor(Date.now() / 1000) - row.first_at < FAIL_WINDOW;
  return { blocked: recent && row.n >= MAX_FAILS, recent };
}
async function addFail(env, ip, recent) {
  if (recent) await env.DB.prepare('UPDATE login_fails SET n = n + 1 WHERE ip = ?1').bind(ip).run();
  else await env.DB.prepare('INSERT INTO login_fails (ip, n, first_at) VALUES (?1, 1, ?2) ON CONFLICT(ip) DO UPDATE SET n = 1, first_at = ?2')
    .bind(ip, Math.floor(Date.now() / 1000)).run();
}
const BLOCKED = () => json({ error: 'Demasiados intentos. Probá de nuevo en 15 minutos.' }, 429);

async function createUser(env, username, password, role) {
  const salt = newSalt();
  await env.DB.prepare('INSERT INTO users (username, hash, salt, role, created_at) VALUES (?1, ?2, ?3, ?4, ?5)')
    .bind(username, await hashPassword(password, salt), salt, role, new Date().toISOString()).run();
  return { username, salt, role };
}

async function setup(request, env, secret, ip) {
  if (await userCount(env.DB)) return json({ error: 'El hub ya tiene usuarios. Iniciá sesión.' }, 409);
  const f = await tooManyFails(env, ip);
  if (f.blocked) return BLOCKED();
  const b = await readBody(request);
  const key = String(env.HUB_PASSWORD || '');
  if (key && !(await sameText(String(b.key || ''), key))) { await addFail(env, ip, f.recent); return json({ error: 'La clave de instalación no es correcta.' }, 401); }
  const username = cleanUser(b.username), password = String(b.password || '');
  if (!USER_RE.test(username)) return json({ error: 'El usuario solo puede tener letras, números, punto, guion o guion bajo (2 a 32).' }, 400);
  const bad = checkPassword(password);
  if (bad) return json({ error: bad }, 400);
  const user = await createUser(env, username, password, 'admin');
  return json({ user: user.username, role: user.role }, 200, { 'set-cookie': await sessionCookie(secret, user) });
}

async function login(request, env, secret, ip) {
  const f = await tooManyFails(env, ip);
  if (f.blocked) return BLOCKED();
  const b = await readBody(request);
  const username = cleanUser(b.username), password = String(b.password || '');
  const row = USER_RE.test(username) ? await env.DB.prepare('SELECT username, hash, salt, role FROM users WHERE username = ?1').bind(username).first() : null;
  // Si el usuario no existe se calcula igual un hash, para no revelar qué usuarios existen por el tiempo de respuesta.
  const hash = await hashPassword(password, row ? row.salt : 'sin-usuario');
  if (!row || !(await sameText(hash, row.hash))) { await addFail(env, ip, f.recent); return json({ error: 'Usuario o contraseña incorrectos.' }, 401); }
  await env.DB.prepare('DELETE FROM login_fails WHERE ip = ?1').bind(ip).run();
  return json({ user: row.username, role: row.role }, 200, { 'set-cookie': await sessionCookie(secret, row) });
}

async function users(request, env, me, path) {
  const method = request.method;
  if (me.role !== 'admin') return json({ error: 'Solo un administrador puede gestionar usuarios.' }, 403);
  if (path.length === 1 && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT username, role, created_at, avatar FROM users ORDER BY created_at').all();
    return json({ users: results });
  }
  if (path.length === 1 && method === 'POST') {
    const b = await readBody(request);
    const username = cleanUser(b.username), password = String(b.password || ''), role = ROLES.has(b.role) ? b.role : 'member';
    if (!USER_RE.test(username)) return json({ error: 'El usuario solo puede tener letras, números, punto, guion o guion bajo (2 a 32).' }, 400);
    const bad = checkPassword(password);
    if (bad) return json({ error: bad }, 400);
    if (await env.DB.prepare('SELECT 1 FROM users WHERE username = ?1').bind(username).first()) return json({ error: 'Ese usuario ya existe.' }, 409);
    await createUser(env, username, password, role);
    return json({ ok: true });
  }
  const target = cleanUser(decodeURIComponent(path[1] || ''));
  if (path.length === 2 && method === 'DELETE') {
    if (target === me.username) return json({ error: 'No podés borrar tu propio usuario.' }, 400);
    await env.DB.prepare('DELETE FROM users WHERE username = ?1').bind(target).run();
    return json({ ok: true });
  }
  if (path.length === 3 && path[2] === 'password' && method === 'POST') {
    const password = String((await readBody(request)).password || '');
    const bad = checkPassword(password);
    if (bad) return json({ error: bad }, 400);
    const salt = newSalt();
    const r = await env.DB.prepare('UPDATE users SET hash = ?1, salt = ?2 WHERE username = ?3').bind(await hashPassword(password, salt), salt, target).run();
    return r.meta && r.meta.changes === 0 ? json({ error: 'Ese usuario no existe.' }, 404) : json({ ok: true });
  }
  return json({ error: 'Ruta inválida.' }, 400);
}

async function changeOwnPassword(request, env, secret, me) {
  const b = await readBody(request);
  const row = await env.DB.prepare('SELECT username, hash, salt, role FROM users WHERE username = ?1').bind(me.username).first();
  if (!row || !(await sameText(await hashPassword(String(b.current || ''), row.salt), row.hash))) return json({ error: 'La contraseña actual no es correcta.' }, 401);
  const password = String(b.password || '');
  const bad = checkPassword(password);
  if (bad) return json({ error: bad }, 400);
  const salt = newSalt();
  await env.DB.prepare('UPDATE users SET hash = ?1, salt = ?2 WHERE username = ?3').bind(await hashPassword(password, salt), salt, me.username).run();
  return json({ ok: true }, 200, { 'set-cookie': await sessionCookie(secret, { ...row, salt }) });
}

export async function onRequest({ request, env, params }) {
  if (!env.DB) return json({ error: 'Falta vincular la base D1 con el nombre DB.' }, 500);
  await ensureTables(env.DB);
  const secret = await sessionSecret(env.DB);

  const path = [].concat(params.path || []);
  const method = request.method;
  const ip = request.headers.get('cf-connecting-ip') || 'desconocida';

  // Todo lo que no sea lectura exige el encabezado propio de la página (bloquea envíos desde otros sitios).
  if (method !== 'GET' && request.headers.get('x-ah') !== '1') return json({ error: 'Solicitud no permitida.' }, 403);

  if (path[0] === 'status' && method === 'GET') return json({ needsSetup: (await userCount(env.DB)) === 0, needsKey: !!env.HUB_PASSWORD });
  if (path[0] === 'setup' && method === 'POST') return setup(request, env, secret, ip);
  if (path[0] === 'login' && method === 'POST') return login(request, env, secret, ip);
  if (path[0] === 'logout' && method === 'POST') return json({ ok: true }, 200, { 'set-cookie': cookie('', 0) });

  const me = await currentUser(request, env, secret);
  if (!me) return json({ error: 'Iniciá sesión para continuar.' }, 401);

  if (path[0] === 'me' && method === 'GET') return json({ user: me.username, role: me.role, avatar: me.avatar || '' });
  if (path[0] === 'avatar' && method === 'POST') {
    const avatar = String((await readBody(request)).avatar || '');
    if (avatar && (avatar.length > MAX_AVATAR || !AVATAR_RE.test(avatar))) return json({ error: 'La foto no es válida o es demasiado grande.' }, 400);
    await env.DB.prepare('UPDATE users SET avatar = ?1 WHERE username = ?2').bind(avatar || null, me.username).run();
    return json({ ok: true });
  }
  if (path[0] === 'password' && method === 'POST') return changeOwnPassword(request, env, secret, me);
  if (path[0] === 'users') return users(request, env, me, path);

  if (path[0] === 'media') {
    if (path.length === 1 && method === 'POST') {
      const data = String((await readBody(request)).data || '');
      const m = MEDIA_RE.exec(data);
      if (!m || data.length > MAX_MEDIA) return json({ error: 'La imagen no es válida o es demasiado grande.' }, 400);
      const id = crypto.randomUUID();
      await env.DB.prepare('INSERT INTO media (id, type, data, created_at) VALUES (?1, ?2, ?3, ?4)').bind(id, m[1], m[2], new Date().toISOString()).run();
      return json({ id, url: '/api/media/' + id });
    }
    const mid = String(path[1] || '');
    if (path.length !== 2 || !/^[0-9a-f-]{36}$/.test(mid)) return json({ error: 'Ruta inválida.' }, 400);
    if (method === 'GET') {
      const row = await env.DB.prepare('SELECT type, data FROM media WHERE id = ?1').bind(mid).first();
      if (!row) return json({ error: 'No existe esa imagen.' }, 404);
      const bin = Uint8Array.from(atob(row.data), (c) => c.charCodeAt(0));
      return new Response(bin, { headers: { 'content-type': row.type, 'cache-control': 'private, max-age=31536000, immutable', 'x-content-type-options': 'nosniff' } });
    }
    if (method === 'DELETE') {
      await env.DB.prepare('DELETE FROM media WHERE id = ?1').bind(mid).run();
      return json({ ok: true });
    }
    return json({ error: 'Método no permitido.' }, 405);
  }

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
