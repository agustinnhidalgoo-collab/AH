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
// Videos: D1 no guarda filas de más de 2 MB, así que cada video se parte en pedazos de 1,5 MB.
const VIDEO_CHUNK = 1_500_000;
const MAX_VIDEO = 80 * 1024 * 1024;
const VIDEO_TYPES = new Set(['video/mp4', 'video/quicktime', 'video/webm']);
const MAX_RANGE = 3_000_000; // lo que se manda por pedido al reproducir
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
    db.prepare('CREATE TABLE IF NOT EXISTS trash (col TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, deleted_at TEXT NOT NULL, deleted_by TEXT)'),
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

// En el plan gratis cada base D1 tiene un tope de 500 MB. Los videos van a una base aparte (binding VIDEOS)
// para que nunca llenen la base del hub. Sin esa base, se usa la principal con un tope chico.
const VIDEO_CAP_OWN = 450 * 1024 * 1024;
const VIDEO_CAP_SHARED = 150 * 1024 * 1024;
const videoReady = new WeakSet();
async function videoDB(env) {
  const db = env.VIDEOS || env.DB;
  if (!videoReady.has(db)) {
    await db.batch([
      db.prepare('CREATE TABLE IF NOT EXISTS videos (id TEXT PRIMARY KEY, type TEXT NOT NULL, size INTEGER NOT NULL, chunk INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS video_chunks (id TEXT NOT NULL, n INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (id, n))'),
    ]);
    videoReady.add(db);
  }
  return { db, cap: env.VIDEOS ? VIDEO_CAP_OWN : VIDEO_CAP_SHARED, own: !!env.VIDEOS };
}

const toBytes = (v) => (v instanceof Uint8Array ? v : new Uint8Array(v instanceof ArrayBuffer ? v : v || []));

async function video(request, env, path) {
  const method = request.method;
  const { db, cap, own } = await videoDB(env);
  if (path.length === 2 && path[1] === 'usage' && method === 'GET') {
    const { used } = await db.prepare('SELECT COALESCE(SUM(size), 0) AS used FROM videos').first();
    return json({ used, cap, own });
  }
  if (path.length === 1 && method === 'POST') {
    const b = await readBody(request);
    const type = String(b.type || ''), size = Number(b.size);
    if (!VIDEO_TYPES.has(type)) return json({ error: 'Subí el video en MP4, MOV o WebM.' }, 400);
    if (!(size > 0) || size > MAX_VIDEO) return json({ error: 'El video tiene que pesar menos de 80 MB.' }, 400);
    const { used } = await db.prepare('SELECT COALESCE(SUM(size), 0) AS used FROM videos').first();
    if (used + size > cap) return json({ error: own ? 'Se llenó el espacio para videos (450 MB). Borrá videos de reels ya publicados para liberar lugar.' : 'Se llenó el espacio para videos (150 MB). Creá la base de videos en Cloudflare para tener 450 MB más, o borrá videos de reels ya publicados.' }, 507);
    const id = crypto.randomUUID();
    await db.prepare('INSERT INTO videos (id, type, size, chunk, done, created_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)').bind(id, type, size, VIDEO_CHUNK, new Date().toISOString()).run();
    return json({ id, chunk: VIDEO_CHUNK, url: '/api/video/' + id });
  }
  const id = String(path[1] || '');
  if (!/^[0-9a-f-]{36}$/.test(id)) return json({ error: 'Ruta inválida.' }, 400);
  const meta = await db.prepare('SELECT type, size, chunk, done FROM videos WHERE id = ?1').bind(id).first();
  if (!meta) return json({ error: 'No existe ese video.' }, 404);
  const total = Math.ceil(meta.size / meta.chunk);

  if (path.length === 3 && method === 'PUT') {
    const n = Number(path[2]);
    if (!Number.isInteger(n) || n < 0 || n >= total || meta.done) return json({ error: 'Parte inválida.' }, 400);
    const bytes = new Uint8Array(await request.arrayBuffer());
    const expected = n === total - 1 ? meta.size - n * meta.chunk : meta.chunk;
    if (bytes.length !== expected) return json({ error: 'La parte llegó incompleta. Probá de nuevo.' }, 400);
    await db.prepare('INSERT INTO video_chunks (id, n, data) VALUES (?1, ?2, ?3) ON CONFLICT(id, n) DO UPDATE SET data = excluded.data').bind(id, n, bytes).run();
    return json({ ok: true });
  }
  if (path.length === 3 && path[2] === 'done' && method === 'POST') {
    const { n } = await db.prepare('SELECT COUNT(*) AS n FROM video_chunks WHERE id = ?1').bind(id).first();
    if (n !== total) return json({ error: 'Faltan partes del video.' }, 400);
    await db.prepare('UPDATE videos SET done = 1 WHERE id = ?1').bind(id).run();
    return json({ ok: true });
  }
  if (path.length === 2 && method === 'DELETE') {
    await db.batch([db.prepare('DELETE FROM video_chunks WHERE id = ?1').bind(id), db.prepare('DELETE FROM videos WHERE id = ?1').bind(id)]);
    return json({ ok: true });
  }
  if (path.length === 2 && method === 'GET') {
    if (!meta.done) return json({ error: 'El video todavía se está subiendo.' }, 409);
    let start = 0, end = meta.size - 1, partial = false;
    const m = /^bytes=(\d*)-(\d*)$/.exec(request.headers.get('range') || '');
    if (m) {
      partial = true;
      if (m[1] === '') { start = Math.max(0, meta.size - Number(m[2])); }
      else { start = Number(m[1]); if (m[2] !== '') end = Math.min(end, Number(m[2])); }
      if (start > end || start >= meta.size) return new Response(null, { status: 416, headers: { 'content-range': `bytes */${meta.size}` } });
    }
    if (end - start + 1 > MAX_RANGE) { end = start + MAX_RANGE - 1; partial = true; }
    const first = Math.floor(start / meta.chunk), last = Math.floor(end / meta.chunk);
    const { results } = await db.prepare('SELECT n, data FROM video_chunks WHERE id = ?1 AND n BETWEEN ?2 AND ?3 ORDER BY n').bind(id, first, last).all();
    const out = new Uint8Array(end - start + 1);
    for (const r of results) {
      const bytes = toBytes(r.data), base = r.n * meta.chunk;
      const from = Math.max(start, base), to = Math.min(end, base + bytes.length - 1);
      if (to >= from) out.set(bytes.subarray(from - base, to - base + 1), from - start);
    }
    const headers = { 'content-type': meta.type, 'accept-ranges': 'bytes', 'content-length': String(out.length), 'cache-control': 'private, max-age=31536000, immutable', 'x-content-type-options': 'nosniff' };
    if (partial) headers['content-range'] = `bytes ${start}-${end}/${meta.size}`;
    return new Response(out, { status: partial ? 206 : 200, headers });
  }
  return json({ error: 'Método no permitido.' }, 405);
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

  if (path[0] === 'video') return video(request, env, path);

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

  // Papelera: nada se borra para siempre. Lo eliminado queda acá y se puede restaurar.
  if (path[0] === 'trash') {
    if (path.length === 1 && method === 'GET') {
      const { results } = await env.DB.prepare('SELECT rowid AS rid, col, id, data, deleted_at, deleted_by FROM trash ORDER BY deleted_at DESC LIMIT 1000').all();
      return json(results.map(r => ({ rid: r.rid, col: r.col, id: r.id, data: JSON.parse(r.data), deletedAt: r.deleted_at, by: r.deleted_by })));
    }
    if (path.length === 3 && path[2] === 'restore' && method === 'POST') {
      const row = await env.DB.prepare('SELECT rowid AS rid, col, id, data FROM trash WHERE rowid = ?1').bind(Number(path[1])).first();
      if (!row) return json({ error: 'Ya no está en la papelera.' }, 404);
      await env.DB.batch([
        env.DB.prepare('INSERT INTO docs (col, id, data, updated_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(col, id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at').bind(row.col, row.id, row.data, new Date().toISOString()),
        env.DB.prepare('DELETE FROM trash WHERE rowid = ?1').bind(row.rid),
      ]);
      return json({ ok: true });
    }
    return json({ error: 'Ruta inválida.' }, 400);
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
    await env.DB.batch([
      env.DB.prepare('INSERT INTO trash (col, id, data, deleted_at, deleted_by) SELECT col, id, data, ?3, ?4 FROM docs WHERE col = ?1 AND id = ?2').bind(col, id, new Date().toISOString(), me.username),
      env.DB.prepare('DELETE FROM docs WHERE col = ?1 AND id = ?2').bind(col, id),
    ]);
    return json({ ok: true });
  }
  return json({ error: 'Método no permitido.' }, 405);
}
