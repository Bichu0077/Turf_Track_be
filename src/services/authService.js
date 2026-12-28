import { supabaseAdmin, supabaseAnon } from '../config/database.js';

const USERS_PER_PAGE = 1000;

export const normalizeEmail = (email) => String(email || '').trim().toLowerCase();
// Exactly one plain address: no spaces, commas, quotes or angle brackets
export const isValidEmail = (email) =>
  typeof email === 'string' && email.length <= 200 &&
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(email);

/**
 * Get a user's role. Only the profiles table is trusted, because users can edit
 * their own auth metadata.
 */
export async function getRole(userId) {
  const { data, error } = await supabaseAdmin.from('profiles').select('role').eq('id', userId).maybeSingle();
  if (error) throw error;
  return data?.role || 'user';
}

/**
 * Super admin access is refused if there is more than one super admin.
 * Returns the reason, or null if the account is fine.
 */
export async function getSuperadminProblem(userId) {
  const { data, error } = await supabaseAdmin.from('profiles').select('id').eq('role', 'superadmin');
  if (error) throw error;
  if (data.length > 1) {
    console.error('Multiple superadmin accounts detected:', data.map((s) => s.id));
    return 'Security violation: Multiple super admin accounts detected. Please contact system administrator.';
  }
  return data[0]?.id === userId ? null : 'Forbidden - Invalid super admin account';
}

/**
 * Get user from authorization header
 */
export async function getUserFromAuthHeader(req) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return { status: 401, error: 'Missing token' };

  const { data, error } = await supabaseAnon.auth.getUser(token);
  if (error) {
    // An outage must not look like a bad token, or the app would sign everyone out
    const isOutage = error.name === 'AuthRetryableFetchError' || error.status >= 500;
    return isOutage
      ? { status: 503, error: 'Sign-in service unavailable. Please try again.' }
      : { status: 401, error: 'Invalid token' };
  }

  const user = data.user;
  return {
    user: {
      sub: user.id,
      id: user.id,
      email: user.email,
      name: user.user_metadata?.name || '',
      role: await getRole(user.id),
    },
    token,
  };
}

/**
 * Get user object by email, or null
 */
export async function getUserByEmail(rawEmail) {
  const email = normalizeEmail(rawEmail);
  if (!email) return null;
  for (let page = 1; ; page += 1) {
    const { data, error } = await supabaseAdmin.auth.admin.listUsers({ page, perPage: USERS_PER_PAGE });
    if (error) throw error;
    const user = data.users.find((u) => normalizeEmail(u.email) === email);
    if (user) return user;
    if (data.users.length < USERS_PER_PAGE) return null;
  }
}
