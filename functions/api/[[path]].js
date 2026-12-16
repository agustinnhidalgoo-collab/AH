// API del hub AH. Solo responde a usuarios que pasaron por Cloudflare Access.
// Variables necesarias en Pages: TEAM_DOMAIN (ej. mi-equipo.cloudflareaccess.com) y POLICY_AUD (Application Audience de Access).
// Binding necesario: base D1 con el nombre DB.

const COLS = new Set(['contents', 'clients', 'quotes', 'projects', 'tasks', 'payments', 'expenses', 'hours', 'metrics', 'goals', 'ideas', 'resources', 'services', 'config']);
const MAX_BODY = 500_000;

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
});

const b64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0));
const decodeJson = (s) => JSON.parse(new TextDecoder().decode(b64url(s)));

let certCache = { at: 0, team: '', keys: [] };
async function accessKeys(team, force = false) {
  if (!force && certCache.team === team && Date.now() - certCache.at < 3600_000) return certCache.keys;
  const r = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error('No se pudieron leer las claves de Access');
  const j = await r.json();
  certCache = { at: Date.now(), team, keys: j.keys || [] };
  return certCache.keys;
}

async function verifyAccess(request, env) {
  const team = String(env.TEAM_DOMAIN || '').replace(/^https?:\/\//, '').replace(/\/+$/, '');
  const aud = String(env.POLICY_AUD || '').trim();
  if (!team || !aud) return { error: 'Falta configurar TEAM_DOMAIN y POLICY_AUD en Cloudflare Pages.', status: 500 };
  const token = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!token) return { error: 'Iniciá sesión para continuar.', status: 401 };
  const parts = token.split('.');
  if (parts.length !== 3) return { error: 'Sesión inválida.', status: 401 };
  let header, payload;
  try { header = decodeJson(parts[0]); payload = decodeJson(parts[1]); } catch { return { error: 'Sesión inválida.', status: 401 }; }
  if (header.alg !== 'RS256') return { error: 'Sesión inválida.', status: 401 };
  let jwk = (await accessKeys(team)).find((k) => k.kid === header.kid);
  if (!jwk) jwk = (await accessKeys(team, true)).find((k) => k.kid === header.kid);
  if (!jwk) return { error: 'Sesión inválida.', status: 401 };
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64url(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
  const now = Date.now() / 1000;
  const auds = [].concat(payload.aud || []);
  if (!ok || !auds.includes(aud) || payload.iss !== `https://${team}` || !(payload.exp > now) || (payload.nbf && payload.nbf > now + 60)) {
    return { error: 'Sesión vencida o inválida. Recargá la página.', status: 401 };
  }
  return { email: payload.email || '' };
}

let tableReady = false;
async function ensureTable(db) {
  if (tableReady) return;
  await db.prepare('CREATE TABLE IF NOT EXISTS docs (col TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (col, id))').run();
  tableReady = true;
}

export async function onRequest({ request, env, params }) {
  let auth;
  try { auth = await verifyAccess(request, env); } catch { return json({ error: 'No se pudo verificar la sesión.' }, 500); }
  if (auth.error) return json({ error: auth.error }, auth.status);
  if (!env.DB) return json({ error: 'Falta vincular la base D1 con el nombre DB.' }, 500);
  await ensureTable(env.DB);

  const path = [].concat(params.path || []);
  const method = request.method;

  if (path[0] === 'me' && method === 'GET') return json({ email: auth.email });

  if (path[0] === 'all' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT col, id, data FROM docs').all();
    const out = {};
    for (const r of results) (out[r.col] ??= []).push({ id: r.id, data: JSON.parse(r.data) });
    return json(out);
  }

  // Escrituras: solo desde la propia página (bloquea envíos desde otros sitios).
  if (request.headers.get('x-ah') !== '1') return json({ error: 'Solicitud no permitida.' }, 403);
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
