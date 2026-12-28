import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import { bookingRequest, startTestApp } from './helpers/testApp.js';

let api;
before(async () => { api = await startTestApp(); });

const lastCode = (email) => api.mail.inbox.filter((m) => m.to === email).at(-1).text.match(/OTP code: (\d{6})/)[1];
const signUp = (email, fields = {}) =>
  api.post('/api/auth/register/start', null, { name: 'Asha', email, phone: '98765', password: 'secret123', ...fields });
const wrong = (code) => (code === '000000' ? '111111' : '000000');

describe('sign-up', () => {
  test('emails a code and creates the account once it is entered', async () => {
    const start = await signUp('New.User@Example.com');
    assert.equal(start.status, 201);
    assert.equal(start.body.devCode, undefined);

    const code = lastCode('new.user@example.com');
    const verify = await api.post('/api/auth/register/verify', null, { transactionId: start.body.transactionId, otp: code });
    assert.equal(verify.status, 200);
    assert.equal(verify.body.user.role, 'user');

    const me = await api.get('/api/auth/me', verify.body.token);
    assert.equal(me.body.user.email, 'new.user@example.com');
    const { rows } = await api.db.query("select email, phone from profiles where email = 'new.user@example.com'");
    assert.deepEqual(rows, [{ email: 'new.user@example.com', phone: '98765' }]);

    const reuse = await api.post('/api/auth/register/verify', null, { transactionId: start.body.transactionId, otp: code });
    assert.equal(reuse.status, 400);
    assert.equal((await signUp('new.user@example.com')).status, 409);
  });

  test('never gives out the turf owner role', async () => {
    const { body } = await signUp('sneaky@example.com', { role: 'admin' });
    const res = await api.post('/api/auth/register/verify', null, { transactionId: body.transactionId, otp: lastCode('sneaky@example.com') });
    assert.equal(res.body.user.role, 'user');
  });

  test('does not store the password or code in readable form', async () => {
    await signUp('private@example.com', { password: 'my-password' });
    const { rows } = await api.db.query('select * from pending_verifications');
    const stored = JSON.stringify(rows);
    assert.ok(!stored.includes('my-password'));
    assert.ok(!stored.includes('private@example.com'));
    assert.ok(!stored.includes(lastCode('private@example.com')));
  });

  test('stops accepting guesses after 5 wrong codes, even all at once', async () => {
    const { body: { transactionId } } = await signUp('guess@example.com');
    const code = lastCode('guess@example.com');
    await Promise.all(Array.from({ length: 5 }, () =>
      api.post('/api/auth/register/verify', null, { transactionId, otp: wrong(code) })));
    const right = await api.post('/api/auth/register/verify', null, { transactionId, otp: code });
    assert.equal(right.status, 400);
    assert.match(right.body.message, /too many times/);
  });

  test('resending replaces the old code', async () => {
    const { body: { transactionId } } = await signUp('resend@example.com');
    const first = lastCode('resend@example.com');
    assert.equal((await api.post('/api/auth/register/resend', null, { transactionId })).status, 200);
    const second = lastCode('resend@example.com');
    if (first !== second) {
      assert.equal((await api.post('/api/auth/register/verify', null, { transactionId, otp: first })).status, 400);
    }
    assert.equal((await api.post('/api/auth/register/verify', null, { transactionId, otp: second })).status, 200);
  });

  test('refuses expired codes', async () => {
    const { body: { transactionId } } = await signUp('late@example.com');
    await api.db.query("update pending_verifications set expires_at = now() - interval '1 second' where id = $1", [transactionId]);
    assert.equal((await api.post('/api/auth/register/verify', null, { transactionId, otp: lastCode('late@example.com') })).status, 400);
    assert.equal((await api.post('/api/auth/register/resend', null, { transactionId })).status, 404);
  });

  test('reports a failed email instead of leaving the user waiting', async () => {
    const { body: { transactionId } } = await signUp('mail@example.com');
    api.mail.state.failing = true;
    try {
      assert.equal((await signUp('mail2@example.com')).status, 502);
      assert.equal((await api.post('/api/auth/register/resend', null, { transactionId })).status, 502);
    } finally { api.mail.state.failing = false; }
  });

  test('limits how many codes one address can be sent', async () => {
    const statuses = [];
    for (let i = 0; i < 6; i += 1) statuses.push((await signUp('flood@example.com', { transactionId: `made-up-${i}` })).status);
    assert.deepEqual(statuses, [201, 201, 201, 201, 201, 429]);

    const { body } = await signUp('flood2@example.com');
    const before = api.mail.inbox.length;
    const resends = await Promise.all(Array.from({ length: 12 }, () => api.post('/api/auth/register/resend', null, body)));
    assert.ok(resends.some((r) => r.status === 429));
    assert.ok(api.mail.inbox.length - before <= 4, 'at most 5 emails for one request');
  });

  test('checks the details', async () => {
    for (const email of ['not-an-email', 'a@b.com,c@d.com', '<a@b.com>', 'a b@c.com']) {
      assert.equal((await signUp(email)).status, 400, email);
    }
    assert.equal((await signUp('short@example.com', { password: '123' })).status, 400);
    assert.equal((await signUp('noname@example.com', { name: ' ' })).status, 400);
  });

  test('works from memory until the migration has been run', async () => {
    await api.db.exec('alter table pending_verifications rename to pv_hidden');
    try {
      const { body: { transactionId } } = await signUp('premigration@example.com');
      const otp = lastCode('premigration@example.com');
      assert.equal((await api.post('/api/auth/register/verify', null, { transactionId, otp })).status, 200);
    } finally { await api.db.exec('alter table pv_hidden rename to pending_verifications'); }
  });

  test('says whether an email is taken', async () => {
    const user = await api.createUser();
    assert.equal((await api.get(`/api/auth/email-available?email=${user.email.toUpperCase()}`)).body.available, false);
    assert.equal((await api.get('/api/auth/email-available?email=free@example.com')).body.available, true);
  });
});

describe('login', () => {
  test('ignores letter case in the email and refuses a wrong password', async () => {
    const user = await api.createUser();
    assert.equal((await api.post('/api/auth/login', null, { email: user.email.toUpperCase(), password: user.password })).status, 200);
    assert.equal((await api.post('/api/auth/login', null, { email: user.email, password: 'nope' })).status, 401);
    assert.equal((await api.post('/api/auth/login', null, {})).status, 400);
  });

  test('blocks repeated wrong passwords for that account only', async () => {
    const [target, other] = [await api.createUser(), await api.createUser()];
    for (let i = 0; i < 10; i += 1) await api.post('/api/auth/login', null, { email: target.email, password: 'nope' });
    assert.equal((await api.post('/api/auth/login', null, target)).status, 429);
    assert.equal((await api.post('/api/auth/login', null, other)).status, 200);
  });

  test('refuses missing and invalid tokens, but not because of an outage', async () => {
    assert.equal((await api.get('/api/auth/me')).status, 401);
    assert.equal((await api.get('/api/auth/me', 'made-up')).status, 401);
    assert.equal((await api.get('/api/auth/me', 'outage')).status, 503);
  });

  test('takes the role from the profile, not from details the user can edit', async () => {
    const user = await api.createUser();
    await api.db.query("update auth.users set user_metadata = '{\"role\":\"admin\"}' where id = $1", [user.id]);
    await api.db.query('delete from profiles where id = $1', [user.id]);
    assert.equal((await api.get('/api/turfs/mine', user.token)).status, 403);
  });
});

describe('forgotten password', () => {
  test('sets a new password with an emailed code, once', async () => {
    const user = await api.createUser();
    const start = await api.post('/api/auth/forgot-password', null, { email: user.email });
    const verify = await api.post('/api/auth/forgot-password/verify', null, { transactionId: start.body.transactionId, otp: lastCode(user.email) });
    const { resetToken } = verify.body;
    assert.equal((await api.post('/api/auth/reset-password', null, { resetToken, newPassword: '123' })).status, 400);
    assert.equal((await api.post('/api/auth/reset-password', null, { resetToken, newPassword: 'brand-new' })).status, 200);
    assert.equal((await api.post('/api/auth/reset-password', null, { resetToken, newPassword: 'again-new' })).status, 400);
    assert.equal((await api.post('/api/auth/login', null, { email: user.email, password: 'brand-new' })).status, 200);
  });

  test('a sign-up code cannot be used to reset a password', async () => {
    const { body: { transactionId } } = await signUp('cross@example.com');
    const res = await api.post('/api/auth/forgot-password/verify', null, { transactionId, otp: lastCode('cross@example.com') });
    assert.equal(res.status, 400);
  });

  test('says when there is no such account', async () => {
    assert.equal((await api.post('/api/auth/forgot-password', null, { email: 'nobody@example.com' })).status, 404);
  });
});

describe('profile', () => {
  test('saves changes and records activity', async () => {
    const user = await api.createUser();
    const res = await api.put('/api/auth/me', user.token, { name: 'Renamed', email: user.email, avatar: 'data:image/png;base64,AAAA' });
    assert.equal(res.status, 200);
    assert.equal(res.body.profile.name, 'Renamed');
    assert.equal(res.body.profile.email, user.email);
    assert.equal(res.body.profile.avatar, 'data:image/png;base64,AAAA');
    const activity = await api.get('/api/auth/activity', user.token);
    assert.equal(activity.body.activities[0].type, 'profile_update');
    assert.ok(!JSON.stringify(activity.body).includes('base64'));
  });

  test('changes the email only with the password and a code sent to the new address', async () => {
    const [user, other] = [await api.createUser(), await api.createUser()];
    const start = (email, currentPassword = user.password) => api.post('/api/auth/me/email', user.token, { email, currentPassword });
    assert.equal((await api.put('/api/auth/me', user.token, { name: 'X', email: 'moved@example.com' })).status, 400);
    assert.equal((await start('moved@example.com', 'wrong')).status, 400);
    assert.equal((await start('bad')).status, 400);
    assert.equal((await start(other.email)).status, 409);

    const { body: { transactionId } } = await start('Moved@Example.com');
    const code = lastCode('moved@example.com');
    const finish = (token, c) => api.post('/api/auth/me/email/verify', token, { transactionId, code: c });
    assert.equal((await finish(user.token, wrong(code))).status, 400);
    assert.equal((await finish(other.token, code)).status, 403);
    assert.equal((await api.get('/api/auth/me', user.token)).body.user.email, user.email);

    assert.equal((await finish(user.token, code)).body.profile.email, 'moved@example.com');
    const { rows } = await api.db.query('select email from profiles where id = $1', [user.id]);
    assert.equal(rows[0].email, 'moved@example.com');
    assert.match(api.mail.inbox.filter((m) => m.to === user.email).at(-1).text, /was just changed/);
  });

  test('cannot be used to change role', async () => {
    const user = await api.createUser();
    const res = await api.put('/api/auth/me', user.token, { name: 'X', role: 'admin' });
    assert.equal(res.body.profile.role, 'user');
  });

  test('changes the password only with the current one', async () => {
    const user = await api.createUser();
    const change = (currentPassword, newPassword) => api.post('/api/auth/change-password', user.token, { currentPassword, newPassword });
    assert.equal((await change('wrong', 'new-secret')).status, 400);
    assert.equal((await change(user.password, '123')).status, 400);
    assert.equal((await change(user.password, 'new-secret')).status, 200);
    assert.equal((await api.post('/api/auth/login', null, { email: user.email, password: 'new-secret' })).status, 200);
  });
});

describe('deleting an account', () => {
  test('erases personal details, ends the session and keeps the booking record', async () => {
    const [owner, user] = [await api.createUser('admin'), await api.createUser()];
    const turf = await api.createTurf(owner.id);
    const { body } = await api.post('/api/bookings', user.token, bookingRequest(turf));

    assert.equal((await api.del('/api/auth/me', user.token)).status, 409, 'upcoming booking');
    await api.post(`/api/bookings/${body.booking.id}/cancel`, user.token);
    assert.equal((await api.del('/api/auth/me', user.token)).status, 200);

    assert.equal((await api.get('/api/auth/me', user.token)).status, 401);
    assert.equal((await api.post('/api/auth/login', null, user)).status, 401);
    const row = await api.booking(body.booking.id);
    assert.equal(row.user_name, 'Deleted user');
    assert.equal(row.user_phone, '');
    assert.ok(!row.user_email.includes('asha'));
  });

  test('is refused while the user still has turfs', async () => {
    const owner = await api.createUser('admin');
    await api.createTurf(owner.id);
    assert.equal((await api.del('/api/auth/me', owner.token)).status, 409);
  });
});
