import { supabaseAdmin } from '../config/database.js';

/**
 * Append user activity log. A failure here never fails the action being logged.
 */
export async function appendUserActivity(userId, { type, message, details = {} }) {
  const { error } = await supabaseAdmin.from('user_activities').insert({ user_id: userId, type, message, details });
  if (error) console.error('Could not save activity:', error.message);
}

/**
 * Get a user's latest activity, newest first
 */
export async function getUserActivities(userId, limit) {
  const { data, error } = await supabaseAdmin
    .from('user_activities')
    .select('id, type, message, details, created_at')
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
    .limit(Math.min(100, Math.max(1, Math.floor(Number(limit)) || 20)));
  if (error) {
    console.error('Could not load activity:', error.message);
    return [];
  }
  return data.map(({ created_at: createdAt, ...rest }) => ({ ...rest, createdAt }));
}
