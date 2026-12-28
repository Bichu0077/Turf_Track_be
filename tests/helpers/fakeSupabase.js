// A small stand-in for Supabase: the REST and auth calls this API makes, backed by
// a real in-process Postgres, so constraints, triggers and migrations are the real ones.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { PGlite } from '@electric-sql/pglite';
import { btree_gist } from '@electric-sql/pglite/contrib/btree_gist';

const migrationsDir = new URL('../../supabase/migrations/', import.meta.url);
export const readMigrations = () =>
  fs.readdirSync(migrationsDir).sort().map((name) => fs.readFileSync(new URL(name, migrationsDir), 'utf8'));

const quote = (value) => `'${String(value).replace(/'/g, "''")}'`;
const ident = (name) => {
  if (!/^\w+$/.test(name)) throw Object.assign(new Error(`Bad identifier ${name}`), { code: 'PGRST100' });
  return `"${name}"`;
};

export async function createDatabase({ migrate = true } = {}) {
  const db = new PGlite({ extensions: { btree_gist } });
  await db.exec(`
    create role anon; create role authenticated; create role service_role bypassrls;
    create schema auth;
    create table auth.users (
      id uuid primary key default gen_random_uuid(), email text unique, password text,
      user_metadata jsonb default '{}', created_at timestamptz default now(),
      last_sign_in_at timestamptz, banned boolean default false);
    grant usage on schema public to anon, authenticated, service_role;
    alter default privileges in schema public grant all on tables to anon, authenticated, service_role;`);
  if (migrate) for (const sql of readMigrations()) await db.exec(sql);
  return db;
}

const OPERATORS = { eq: '=', neq: '<>', lt: '<', lte: '<=', gt: '>', gte: '>=', ilike: 'ilike' };

function condition(column, expression) {
  const [, operator, value] = expression.match(/^(\w+)\.(.*)$/s);
  if (operator === 'in') {
    const list = value.slice(1, -1);
    return list ? `${ident(column)} in (${list.split(',').map((v) => quote(v.replace(/^"|"$/g, ''))).join(',')})` : 'false';
  }
  return `${ident(column)} ${OPERATORS[operator]} ${quote(value)}`;
}

function whereClause(params) {
  const parts = [];
  for (const [key, value] of params) {
    if (['select', 'order', 'limit', 'offset', 'columns', 'on_conflict'].includes(key)) continue;
    if (key === 'or') {
      const any = value.slice(1, -1).split(',').map((c) => {
        const [, column, expression] = c.match(/^(\w+)\.(.*)$/s);
        return condition(column, expression);
      });
      parts.push(`(${any.join(' or ')})`);
    } else {
      parts.push(condition(key, value));
    }
  }
  return parts.length ? `where ${parts.join(' and ')}` : '';
}

function columnList(select, table) {
  return (select || '*').split(',').map((column) => {
    if (column === '*') return `${ident(table)}.*`;
    if (table === 'bookings' && column === 'turfs(owner)') {
      return "(select jsonb_build_object('owner', t.owner) from turfs t where t.id = bookings.turf_id) as turfs";
    }
    return ident(column);
  }).join(', ');
}

async function rest(db, req, url, body) {
  const table = url.pathname.replace('/rest/v1/', '');
  const params = url.searchParams;
  const prefer = req.headers.prefer || '';
  const rows = async (sql) => (await db.query(`with r as (${sql}) select coalesce(json_agg(r), '[]') as rows from r`)).rows[0].rows;

  if (table.startsWith('rpc/')) {
    const args = Object.entries(body).map(([k, v]) => `${ident(k)} => ${quote(v)}`).join(', ');
    return { json: await rows(`select * from ${ident(table.slice(4))}(${args})`) };
  }

  const name = ident(table);
  const columns = columnList(params.get('select'), table);
  if (req.method === 'GET' || req.method === 'HEAD') {
    const where = whereClause(params);
    const order = (params.get('order') || '').split(',').filter(Boolean).map((o) => {
      const [column, direction] = o.split('.');
      return `${ident(column)} ${direction === 'desc' ? 'desc' : 'asc'}`;
    });
    const offset = Number(params.get('offset') || 0);
    const headers = {};
    if (prefer.includes('count=exact')) {
      const total = (await db.query(`select count(*)::int as n from ${name} ${where}`)).rows[0].n;
      headers['content-range'] = `*/${total}`;
      if (offset > total) return { status: 416, json: { code: 'PGRST103', message: 'Requested range not satisfiable' }, headers };
    }
    const json = await rows(`select ${columns} from ${name} ${where}
      ${order.length ? `order by ${order.join(', ')}` : ''}
      limit ${Math.min(1000, Number(params.get('limit') || 1000))} offset ${offset}`);
    return { json, headers };
  }

  if (req.method === 'POST') {
    const keys = Object.keys(body).map(ident);
    const upsert = prefer.includes('merge-duplicates')
      ? `on conflict (id) do update set ${keys.map((k) => `${k} = excluded.${k}`).join(', ')}` : '';
    const json = await rows(`insert into ${name} (${keys}) select ${keys}
      from json_populate_record(null::${name}, ${quote(JSON.stringify(body))}) ${upsert} returning ${columns}`);
    return { status: 201, json };
  }
  if (req.method === 'PATCH') {
    const set = Object.keys(body).map((k) => `${ident(k)} = (select ${ident(k)} from json_populate_record(null::${name}, ${quote(JSON.stringify(body))}))`);
    return { json: await rows(`update ${name} set ${set.join(', ')} ${whereClause(params)} returning ${columns}`) };
  }
  return { json: await rows(`delete from ${name} ${whereClause(params)} returning ${columns}`) };
}

async function authApi(db, sessions, req, url, body) {
  const path = url.pathname.replace('/auth/v1', '');
  const toUser = (row) => ({ id: row.id, email: row.email, user_metadata: row.user_metadata, created_at: row.created_at, last_sign_in_at: row.last_sign_in_at, aud: 'authenticated' });
  const one = async (sql, args) => (await db.query(sql, args)).rows[0];
  const fail = (status, error_code, msg) => ({ status, json: { code: status, error_code, msg } });
  const token = (req.headers.authorization || '').slice(7);

  if (path === '/token') {
    const user = await one('update auth.users set last_sign_in_at = now() where email = $1 and password = $2 and not banned returning *', [body.email, body.password]);
    if (!user) return fail(400, 'invalid_credentials', 'Invalid login credentials');
    const accessToken = `token-${crypto.randomUUID()}`;
    sessions.set(accessToken, user.id);
    return { json: { access_token: accessToken, token_type: 'bearer', expires_in: 3600, refresh_token: 'r', user: toUser(user) } };
  }
  if (path === '/user') {
    if (token === 'outage') return fail(503, 'unavailable', 'Service unavailable');
    const user = await one('select * from auth.users where id = $1 and not banned', [sessions.get(token) || null]);
    return user ? { json: toUser(user) } : fail(403, 'bad_jwt', 'invalid JWT');
  }
  if (path === '/logout') {
    const userId = sessions.get(token);
    for (const [t, id] of sessions) if (id === userId) sessions.delete(t);
    return { status: 204 };
  }
  if (path === '/admin/users' && req.method === 'POST') {
    if (await one('select 1 from auth.users where email = $1', [body.email])) return fail(422, 'email_exists', 'A user with this email address has already been registered');
    return { json: toUser(await one('insert into auth.users (email, password, user_metadata) values ($1, $2, $3) returning *', [body.email, body.password, body.user_metadata])) };
  }
  if (path === '/admin/users') {
    const perPage = Number(url.searchParams.get('per_page'));
    const { rows } = await db.query('select * from auth.users order by created_at limit $1 offset $2', [perPage, (Number(url.searchParams.get('page')) - 1) * perPage]);
    return { json: { users: rows.map(toUser) } };
  }

  const user = await one('select * from auth.users where id = $1', [path.replace('/admin/users/', '')]);
  if (!user) return fail(404, 'user_not_found', 'User not found');
  if (req.method === 'DELETE') await db.query('delete from auth.users where id = $1', [user.id]);
  if (req.method === 'PUT') {
    if (body.email && await one('select 1 from auth.users where email = $1 and id <> $2', [body.email, user.id])) {
      return fail(422, 'email_exists', 'A user with this email address has already been registered');
    }
    const updated = await one(
      `update auth.users set email = coalesce($2, email), password = coalesce($3, password),
        user_metadata = user_metadata || coalesce($4, '{}'::jsonb), banned = banned or $5 where id = $1 returning *`,
      [user.id, body.email ?? null, body.password ?? null, body.user_metadata ?? null, Boolean(body.ban_duration)]);
    return { json: toUser(updated) };
  }
  return { json: toUser(user) };
}

export async function startFakeSupabase() {
  const db = await createDatabase();
  const sessions = new Map();
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const url = new URL(req.url, 'http://localhost');
    const isRest = url.pathname.startsWith('/rest/');
    let result;
    try {
      const body = raw ? JSON.parse(raw) : {};
      result = isRest ? await rest(db, req, url, body) : await authApi(db, sessions, req, url, body);
    } catch (err) {
      if (!err.code) console.error('Fake Supabase error:', err);
      result = { status: err.code === '23505' || err.code === '23P01' ? 409 : 400, json: { code: err.code || 'XX000', message: err.message } };
    }
    const { headers = {} } = result;
    let { status = 200, json } = result;
    if (status < 300 && isRest && String(req.headers.accept).includes('vnd.pgrst.object')) {
      if (json.length === 1) [json] = json;
      else { status = 406; json = { code: 'PGRST116', message: 'Cannot coerce the result to a single JSON object', details: `The result contains ${json.length} rows` }; }
    }
    res.writeHead(status, { 'content-type': 'application/json', ...headers });
    res.end(json === undefined || req.method === 'HEAD' ? undefined : JSON.stringify(json));
  });
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  return {
    db,
    url: `http://127.0.0.1:${server.address().port}`,
    close: async () => { server.closeAllConnections(); server.close(); await db.close(); },
  };
}
