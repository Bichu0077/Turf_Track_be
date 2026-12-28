import crypto from 'crypto';
import { supabaseAdmin, supabaseServiceKey } from '../config/database.js';
import { OTP_EXPIRY_SECONDS } from '../config/constants.js';

export const MAX_ATTEMPTS = 5;

// Used only until the pending_verifications migration has been run
const memory = new Map();

const key = crypto.createHash('sha256').update(`verifications:${supabaseServiceKey}`).digest();
const tableMissing = (error) => ['42P01', '42883', 'PGRST202', 'PGRST205'].includes(error?.code);

// A pending sign-up holds the chosen password, so payloads are encrypted at rest
function encrypt(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64');
}

function decrypt(text) {
  const raw = Buffer.from(text, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
  decipher.setAuthTag(raw.subarray(12, 28));
  return JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8'));
}

const hashCode = (id, code) => crypto.createHmac('sha256', key).update(`${id}:${code}`).digest('hex');

function codeMatches(row, code) {
  const expected = Buffer.from(row.code_hash || '', 'hex');
  const actual = Buffer.from(hashCode(row.id, code), 'hex');
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

const expiry = () => new Date(Date.now() + OTP_EXPIRY_SECONDS * 1000).toISOString();
const isUuid = (id) => /^[0-9a-f-]{36}$/i.test(String(id));

/**
 * Store a pending request and return its id
 */
export async function createVerification(kind, payload, code = null) {
  const id = crypto.randomUUID();
  const row = {
    id,
    kind,
    payload: encrypt(payload),
    code_hash: code === null ? null : hashCode(id, code),
    attempts: 0,
    expires_at: expiry(),
  };
  await supabaseAdmin.from('pending_verifications').delete().lt('expires_at', new Date().toISOString());
  const { error } = await supabaseAdmin.from('pending_verifications').insert(row);
  if (tableMissing(error)) {
    console.warn('pending_verifications is missing; run the migrations in supabase/migrations');
    memory.set(id, row);
  } else if (error) {
    throw error;
  }
  return id;
}

/**
 * Look up a pending request without counting an attempt
 */
export async function getVerification(id, kind) {
  if (!isUuid(id)) return null;
  const { data, error } = await supabaseAdmin
    .from('pending_verifications').select('*').eq('id', id).eq('kind', kind).maybeSingle();
  if (error && !tableMissing(error)) throw error;
  const row = tableMissing(error) ? memory.get(id) : data;
  if (!row || row.kind !== kind || new Date(row.expires_at) <= new Date()) return null;
  return { id, payload: decrypt(row.payload) };
}

/**
 * Check a code. Every call uses up one of the allowed attempts.
 * Returns { payload } or { error }.
 */
export async function checkCode(id, kind, code) {
  const expired = { error: 'This code has expired or has been tried too many times. Please request a new one.' };
  if (!isUuid(id)) return expired;
  const { data, error } = await supabaseAdmin
    .rpc('claim_verification_attempt', { p_id: id, p_kind: kind, p_max: MAX_ATTEMPTS });
  if (error && !tableMissing(error)) throw error;

  let row = data?.[0];
  if (tableMissing(error)) {
    row = memory.get(id);
    if (row && (row.kind !== kind || row.attempts >= MAX_ATTEMPTS || new Date(row.expires_at) <= new Date())) row = null;
    if (row) row.attempts += 1;
  }
  if (!row) return expired;
  return codeMatches(row, String(code)) ? { payload: decrypt(row.payload) } : { error: 'Invalid OTP' };
}

/**
 * Replace the code of a pending request and restart its expiry
 */
export async function replaceCode(id, code) {
  const changes = { code_hash: hashCode(id, code), attempts: 0, expires_at: expiry() };
  const { error } = await supabaseAdmin.from('pending_verifications').update(changes).eq('id', id);
  if (tableMissing(error)) Object.assign(memory.get(id) || {}, changes);
  else if (error) throw error;
}

/**
 * Remove a request. Returns false if someone else already used it.
 */
export async function consumeVerification(id) {
  const { data, error } = await supabaseAdmin.from('pending_verifications').delete().eq('id', id).select('id');
  if (tableMissing(error)) return memory.delete(id);
  if (error) throw error;
  return data.length > 0;
}
