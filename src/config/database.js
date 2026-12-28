import { createClient } from '@supabase/supabase-js';

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseAnonKey = process.env.SUPABASE_ANON_KEY;
const supabaseServiceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!supabaseUrl || !supabaseAnonKey || !supabaseServiceKey) {
  throw new Error('Missing Supabase settings. Set SUPABASE_URL, SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY.');
}

const options = { auth: { persistSession: false, autoRefreshToken: false } };

export const supabaseAdmin = createClient(supabaseUrl, supabaseServiceKey, options);
export const supabaseAnon = createClient(supabaseUrl, supabaseAnonKey, options);

// Signing in stores the session on the client, so each sign-in gets its own
export const createSignInClient = () => createClient(supabaseUrl, supabaseAnonKey, options);

export { supabaseServiceKey };

const PAGE_SIZE = 1000;

/**
 * Read every row of a query. Supabase returns at most 1000 rows at a time.
 * buildQuery must return a new, consistently ordered query on each call.
 */
export async function fetchAll(buildQuery) {
  const rows = [];
  for (;;) {
    const { data, error } = await buildQuery().range(rows.length, rows.length + PAGE_SIZE - 1);
    if (error) throw error;
    rows.push(...data);
    if (data.length < PAGE_SIZE) return rows;
  }
}
