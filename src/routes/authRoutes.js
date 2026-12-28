import crypto from 'crypto';
import express from 'express';
import { createSignInClient, supabaseAdmin } from '../config/database.js';
import { MIN_PASSWORD_LENGTH, OTP_EXPIRY_SECONDS } from '../config/constants.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { auth } from '../middleware/auth.js';
import { authFloodLimit, loginLimit } from '../middleware/rateLimits.js';
import {
  getRole, getSuperadminProblem, getUserByEmail, isValidEmail, normalizeEmail,
} from '../services/authService.js';
import { sendEmailChangedNotice, sendOtpEmail } from '../services/emailService.js';
import {
  checkCode, consumeVerification, createVerification, getVerification, replaceCode,
} from '../services/verificationStore.js';
import { appendUserActivity, getUserActivities } from '../utils/activityLogger.js';
import { formatDate } from '../utils/dateFormatter.js';
import { getImageProblem } from '../utils/imageUtils.js';
import { generateOtpCode } from '../utils/otpGenerator.js';
import { todayAtTurf } from '../utils/timeUtils.js';

const router = express.Router();
const MAX_AVATAR_MB = 1;

const devCode = (code) =>
  String(process.env.EXPOSE_DEV_OTP || '').toLowerCase() === 'true' ? { devCode: code } : {};

const TOO_MANY_CODES = 'Too many codes requested. Please try again in 15 minutes.';

const passwordProblem = (password) =>
  typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH
    ? `Password must be at least ${MIN_PASSWORD_LENGTH} characters`
    : null;

// Send a code, reporting a failure instead of leaving the user waiting for it
async function emailCode(res, email, code) {
  try {
    await sendOtpEmail(email, code);
    return true;
  } catch (err) {
    console.error('Failed to send OTP email:', err.message);
    res.status(502).json({ message: 'We could not send the code by email. Please try again later.' });
    return false;
  }
}

function sessionResponse(session, { name, role }) {
  const { user } = session;
  const createdAt = formatDate(user.created_at);
  return {
    token: session.access_token,
    user: {
      id: user.id, name, email: user.email, role, createdAt, memberSince: createdAt, lastLoginAt: new Date().toISOString(),
    },
  };
}

// Check if an email is already registered
router.get('/email-available', authFloodLimit, asyncHandler(async (req, res) => {
  const email = normalizeEmail(req.query.email);
  if (!email) return res.status(400).json({ message: 'Missing email' });
  res.json({ available: !(await getUserByEmail(email)) });
}));

// Start registration: create pending registration and send OTP.
// Everyone signs up as a customer; turf owners are given their role by the platform.
router.post('/register/start', authFloodLimit, asyncHandler(async (req, res) => {
  const { name, phone, password } = req.body || {};
  const email = normalizeEmail(req.body?.email);
  if (typeof name !== 'string' || !name.trim() || !email || !password) {
    return res.status(400).json({ message: 'Missing fields' });
  }
  if (!isValidEmail(email)) return res.status(400).json({ message: 'Invalid email address' });
  const problem = passwordProblem(password);
  if (problem) return res.status(400).json({ message: problem });
  if (await getUserByEmail(email)) return res.status(409).json({ message: 'Account is already registered' });

  const code = generateOtpCode();
  const pending = { name: name.trim().slice(0, 100), email, phone: phone ? String(phone).slice(0, 20) : null, password };
  const transactionId = await createVerification('registration', pending, code);
  if (!transactionId) return res.status(429).json({ message: TOO_MANY_CODES });
  if (!(await emailCode(res, email, code))) return;
  res.status(201).json({ transactionId, email, expiresInSeconds: OTP_EXPIRY_SECONDS, ...devCode(code) });
}));

// Verify OTP and complete registration
router.post('/register/verify', authFloodLimit, asyncHandler(async (req, res) => {
  const { transactionId, code, otp } = req.body || {};
  const providedCode = otp || code;
  if (!transactionId || !providedCode) return res.status(400).json({ message: 'Missing transaction or code' });

  const { payload, error } = await checkCode(transactionId, 'registration', providedCode);
  if (error) return res.status(400).json({ message: error });
  if (!(await consumeVerification(transactionId))) {
    return res.status(409).json({ message: 'This code has already been used' });
  }

  const { name, email, phone, password } = payload;
  const { data: created, error: createError } = await supabaseAdmin.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
    user_metadata: { name, phone },
  });
  if (createError) return res.status(400).json({ message: createError.message });

  const { error: profileError } = await supabaseAdmin
    .from('profiles').upsert({ id: created.user.id, name, phone, email, role: 'user' });
  if (profileError) {
    // Without a profile the account is unusable, so let the user sign up again
    await supabaseAdmin.auth.admin.deleteUser(created.user.id);
    throw profileError;
  }

  const { data, error: signInError } = await createSignInClient().auth.signInWithPassword({ email, password });
  if (signInError) throw signInError;
  res.json(sessionResponse(data.session, { name, role: 'user' }));
}));

// Resend the code for a pending registration or password reset
const resendCode = (kind) => asyncHandler(async (req, res) => {
  const { transactionId } = req.body || {};
  if (!transactionId) return res.status(400).json({ message: 'Missing transaction' });
  const pending = await getVerification(transactionId, kind);
  if (!pending) return res.status(404).json({ message: 'This request has expired. Please start again.' });

  const code = generateOtpCode();
  if (!(await replaceCode(pending, code))) return res.status(429).json({ message: TOO_MANY_CODES });
  if (!(await emailCode(res, pending.payload.email, code))) return;
  res.json({ expiresInSeconds: OTP_EXPIRY_SECONDS, ...devCode(code) });
});
router.post('/register/resend', authFloodLimit, resendCode('registration'));
router.post('/forgot-password/resend', authFloodLimit, resendCode('password_reset'));

// Login
router.post('/login', authFloodLimit, loginLimit, asyncHandler(async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const { password } = req.body || {};
  if (!email || typeof password !== 'string') return res.status(400).json({ message: 'Email and password are required' });

  const { data, error } = await createSignInClient().auth.signInWithPassword({ email, password });
  if (error && (error.name === 'AuthRetryableFetchError' || error.status >= 500)) {
    return res.status(503).json({ message: 'Sign-in is unavailable right now. Please try again.' });
  }
  if (error || !data.session) return res.status(401).json({ message: 'Invalid credentials' });

  const role = await getRole(data.user.id);
  const problem = role === 'superadmin' && await getSuperadminProblem(data.user.id);
  if (problem) return res.status(403).json({ message: problem });

  res.json(sessionResponse(data.session, { name: data.user.user_metadata?.name || '', role }));
}));

// Start forgot password: create pending reset and send OTP
router.post('/forgot-password', authFloodLimit, asyncHandler(async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  if (!email) return res.status(400).json({ message: 'Missing email' });
  if (!(await getUserByEmail(email))) return res.status(404).json({ message: 'No account found with that email' });

  const code = generateOtpCode();
  const transactionId = await createVerification('password_reset', { email }, code);
  if (!transactionId) return res.status(429).json({ message: TOO_MANY_CODES });
  if (!(await emailCode(res, email, code))) return;
  res.status(201).json({ transactionId, email, expiresInSeconds: OTP_EXPIRY_SECONDS, ...devCode(code) });
}));

// Verify forgot password OTP -> issue reset token
router.post('/forgot-password/verify', authFloodLimit, asyncHandler(async (req, res) => {
  const { transactionId, code, otp } = req.body || {};
  const providedCode = otp || code;
  if (!transactionId || !providedCode) return res.status(400).json({ message: 'Missing transaction or code' });

  const { payload, error } = await checkCode(transactionId, 'password_reset', providedCode);
  if (error) return res.status(400).json({ message: error });
  if (!(await consumeVerification(transactionId))) {
    return res.status(409).json({ message: 'This code has already been used' });
  }

  const { email } = payload;
  const resetToken = await createVerification('reset_token', { email });
  if (!resetToken) return res.status(429).json({ message: TOO_MANY_CODES });
  res.json({ resetToken, email, expiresInSeconds: OTP_EXPIRY_SECONDS });
}));

// Perform password reset with reset token
router.post('/reset-password', authFloodLimit, asyncHandler(async (req, res) => {
  const { resetToken, newPassword } = req.body || {};
  if (!resetToken || !newPassword) return res.status(400).json({ message: 'Missing reset token or new password' });
  const problem = passwordProblem(newPassword);
  if (problem) return res.status(400).json({ message: problem });

  const pending = await getVerification(resetToken, 'reset_token');
  if (!pending) return res.status(400).json({ message: 'Invalid or expired reset token' });
  const user = await getUserByEmail(pending.payload.email);
  if (!user) return res.status(404).json({ message: 'User not found' });
  if (!(await consumeVerification(resetToken))) {
    return res.status(400).json({ message: 'Invalid or expired reset token' });
  }

  const { error } = await supabaseAdmin.auth.admin.updateUserById(user.id, { password: newPassword });
  if (error) return res.status(400).json({ message: error.message });
  res.json({ message: 'Password updated' });
}));

async function loadUser(userId) {
  const [authResult, profileResult] = await Promise.all([
    supabaseAdmin.auth.admin.getUserById(userId),
    supabaseAdmin
      .from('profiles')
      .select('id, name, phone, location, company, role, profile_pic')
      .eq('id', userId)
      .maybeSingle(),
  ]);
  if (authResult.error) throw authResult.error;
  if (profileResult.error) throw profileResult.error;
  if (!profileResult.data) return null;

  const { user } = authResult.data;
  const createdAt = formatDate(user.created_at);
  return {
    ...profileResult.data,
    email: user.email,
    avatar: profileResult.data.profile_pic,
    createdAt,
    memberSince: createdAt,
    lastLoginAt: formatDate(user.last_sign_in_at),
  };
}

// Get current user
router.get(['/me', '/profile'], auth(), asyncHandler(async (req, res) => {
  const user = await loadUser(req.user.id);
  if (!user) return res.status(404).json({ message: 'Profile not found' });
  res.json({ user });
}));

// Recent activity endpoint
router.get('/activity', auth(), asyncHandler(async (req, res) => {
  res.json({ activities: await getUserActivities(req.user.id, req.query.limit) });
}));

// Update profile
router.put('/me', auth(), asyncHandler(async (req, res) => {
  const body = req.body || {};
  const userId = req.user.id;

  const changes = {};
  for (const field of ['name', 'phone', 'location', 'company']) {
    if (body[field] === undefined) continue;
    const value = String(body[field] ?? '').trim();
    if (value.length > 200) return res.status(400).json({ message: `The ${field} is too long` });
    changes[field] = value;
  }
  if (changes.name === '') return res.status(400).json({ message: 'Name is required' });
  if (body.avatar !== undefined) {
    const problem = body.avatar ? getImageProblem(body.avatar, MAX_AVATAR_MB) : null;
    if (problem) return res.status(400).json({ message: problem });
    changes.profile_pic = body.avatar || null;
  }

  // The email is how the account is recovered, so changing it needs a code (below)
  if (body.email !== undefined && normalizeEmail(body.email) !== normalizeEmail(req.user.email)) {
    return res.status(400).json({ message: 'Please use "Change email" to change your email address' });
  }

  const changedFields = Object.keys(changes);
  if (changedFields.length > 0) {
    const { error } = await supabaseAdmin.from('profiles').update(changes).eq('id', userId);
    if (error) throw error;
    await appendUserActivity(userId, {
      type: 'profile_update',
      message: 'Updated profile information',
      details: { fields: changedFields },
    });
  }
  res.json({ message: 'Profile updated successfully', profile: await loadUser(userId) });
}));

// Start an email change: check the password and send a code to the new address
router.post('/me/email', authFloodLimit, auth(), asyncHandler(async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const { currentPassword } = req.body || {};
  if (!isValidEmail(email)) return res.status(400).json({ message: 'Invalid email address' });
  if (typeof currentPassword !== 'string' || !currentPassword) {
    return res.status(400).json({ message: 'Current password is required' });
  }
  const { error: signInError } = await createSignInClient().auth
    .signInWithPassword({ email: req.user.email, password: currentPassword });
  if (signInError) return res.status(400).json({ message: 'Current password is incorrect' });
  if (await getUserByEmail(email)) return res.status(409).json({ message: 'That email is already in use' });

  const code = generateOtpCode();
  const transactionId = await createVerification('email_change', { email, userId: req.user.id }, code);
  if (!transactionId) return res.status(429).json({ message: TOO_MANY_CODES });
  if (!(await emailCode(res, email, code))) return;
  res.status(201).json({ transactionId, email, expiresInSeconds: OTP_EXPIRY_SECONDS, ...devCode(code) });
}));

// Finish an email change with the code
router.post('/me/email/verify', authFloodLimit, auth(), asyncHandler(async (req, res) => {
  const { transactionId, code } = req.body || {};
  if (!transactionId || !code) return res.status(400).json({ message: 'Missing transaction or code' });
  const { payload, error } = await checkCode(transactionId, 'email_change', code);
  if (error) return res.status(400).json({ message: error });
  if (payload.userId !== req.user.id) return res.status(403).json({ message: 'Forbidden' });
  if (!(await consumeVerification(transactionId))) {
    return res.status(409).json({ message: 'This code has already been used' });
  }

  const { email } = payload;
  const { error: updateError } = await supabaseAdmin.auth.admin
    .updateUserById(req.user.id, { email, email_confirm: true });
  if (updateError) return res.status(400).json({ message: updateError.message });
  const { error: profileError } = await supabaseAdmin.from('profiles').update({ email }).eq('id', req.user.id);
  if (profileError) console.error('Could not update the profile email:', profileError.message);

  await sendEmailChangedNotice(req.user.email);
  await appendUserActivity(req.user.id, { type: 'email_update', message: 'Changed account email' });
  res.json({ message: 'Email changed', profile: await loadUser(req.user.id) });
}));

// Change password
router.post('/change-password', authFloodLimit, auth(), asyncHandler(async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!currentPassword || !newPassword) {
    return res.status(400).json({ message: 'Both current password and new password are required' });
  }
  const problem = passwordProblem(newPassword);
  if (problem) return res.status(400).json({ message: problem });
  if (currentPassword === newPassword) {
    return res.status(400).json({ message: 'New password must be different from current password' });
  }

  const { error: signInError } = await createSignInClient().auth
    .signInWithPassword({ email: req.user.email, password: currentPassword });
  if (signInError) return res.status(400).json({ message: 'Current password is incorrect' });

  const { error } = await supabaseAdmin.auth.admin.updateUserById(req.user.id, { password: newPassword });
  if (error) return res.status(400).json({ message: `Failed to update password: ${error.message}` });

  await appendUserActivity(req.user.id, { type: 'password_change', message: 'Changed account password' });
  res.json({ message: 'Password changed successfully' });
}));

// Delete the account. Personal details are erased, but the bookings stay without
// them, because turf owners still need their payment history.
router.delete('/me', auth(), asyncHandler(async (req, res) => {
  const { id, role } = req.user;
  if (role === 'superadmin') return res.status(403).json({ message: 'The super admin account cannot be deleted' });

  const [turfs, upcoming] = await Promise.all([
    supabaseAdmin.from('turfs').select('id').eq('owner', id).limit(1),
    supabaseAdmin.from('bookings').select('id').eq('user_id', id).eq('booking_status', 'confirmed')
      .gte('booking_date', todayAtTurf()).limit(1),
  ]);
  if (turfs.error || upcoming.error) throw turfs.error || upcoming.error;
  if (turfs.data.length) return res.status(409).json({ message: 'Please delete your turfs before deleting your account' });
  if (upcoming.data.length) {
    return res.status(409).json({ message: 'Please cancel your upcoming bookings before deleting your account' });
  }

  const email = `deleted-${id}@deleted.invalid`;
  const updates = [
    supabaseAdmin.from('bookings').update({ user_name: 'Deleted user', user_email: email, user_phone: '' }).eq('user_id', id),
    supabaseAdmin.from('profiles')
      .update({ name: 'Deleted user', email, phone: null, location: null, company: null, profile_pic: null, role: 'user' })
      .eq('id', id),
  ];
  for (const { error } of await Promise.all(updates)) if (error) throw error;
  await supabaseAdmin.from('user_activities').delete().eq('user_id', id);

  const { error } = await supabaseAdmin.auth.admin.updateUserById(id, {
    email,
    email_confirm: true,
    password: crypto.randomBytes(32).toString('base64url'),
    user_metadata: { name: null, phone: null },
    ban_duration: '876000h',
  });
  if (error) throw error;
  const { error: signOutError } = await supabaseAdmin.auth.admin.signOut(req.token, 'global');
  if (signOutError) console.error('Could not end the sessions of a deleted account:', signOutError.message);

  res.json({ message: 'Account deleted' });
}));

export default router;
