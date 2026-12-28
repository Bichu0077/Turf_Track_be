import assert from 'node:assert/strict';
import { before, beforeEach, describe, test } from 'node:test';
import { bookingRequest, indiaDate, startTestApp } from './helpers/testApp.js';

let api; let owner; let user; let turf;
before(async () => {
  api = await startTestApp();
  owner = await api.createUser('admin');
});
beforeEach(async () => { [turf, user] = [await api.createTurf(owner.id), await api.createUser()]; });

const book = (fields, token = user.token) => api.post('/api/bookings', token, bookingRequest(turf, fields));

describe('booking with cash', () => {
  test('saves the booking at the turf\'s price and emails the customer', async () => {
    const res = await book({ totalAmount: 1 });
    assert.equal(res.status, 201);
    const { booking } = res.body;
    assert.equal(booking.totalAmount, 2000);
    assert.equal(booking.paymentStatus, 'pending');
    assert.equal(booking.startTime, '10:00');
    const mail = api.mail.inbox.at(-1);
    assert.equal(mail.to, 'asha@example.com');
    assert.match(mail.text, /Your booking is confirmed/);
    assert.match(mail.text, /Please pay at the turf/);
  });

  test('still succeeds when the email cannot be sent', async () => {
    api.mail.state.failing = true;
    try { assert.equal((await book()).status, 201); } finally { api.mail.state.failing = false; }
  });

  test('works without a phone number', async () => {
    assert.equal((await book({ userPhone: undefined })).status, 201);
  });

  test('refuses overlaps but allows back-to-back slots', async () => {
    assert.equal((await book()).status, 201);
    assert.equal((await book({ startTime: '11:00', endTime: '13:00' })).status, 409);
    assert.equal((await book({ startTime: '12:00', endTime: '13:00' })).status, 201);
  });

  test('gives a slot to only one of many simultaneous requests', async () => {
    const results = await Promise.all(Array.from({ length: 6 }, () => book()));
    assert.deepEqual(results.map((r) => r.status).sort(), [201, 409, 409, 409, 409, 409]);
  });

  test('can end at midnight', async () => {
    turf = await api.createTurf(owner.id, { close: '00:00' });
    const res = await book({ startTime: '22:00', endTime: '00:00' });
    assert.equal(res.status, 201);
    assert.equal(res.body.booking.totalAmount, 2000);
    const { body } = await api.get(`/api/turfs/${turf.id}/availability?date=${indiaDate(120)}`);
    assert.deepEqual(body.bookedTimes, ['22:00', '23:00']);
    assert.equal((await book({ startTime: '23:00', endTime: '00:00' })).status, 409);
  });

  test('refuses invalid requests', async () => {
    const status = async (fields) => (await book(fields)).status;
    assert.equal(await status({ date: indiaDate(-24) }), 400);
    assert.equal(await status({ startTime: '03:00', endTime: '04:00' }), 400);
    assert.equal(await status({ endTime: '09:00' }), 400);
    assert.equal(await status({ userEmail: 'nope' }), 400);
    assert.equal(await status({ userEmail: 'a@b.com,c@d.com' }), 400);
    assert.equal(await status({ userName: undefined }), 400);
    assert.equal(await status({ paymentMethod: 'online' }), 400);
    assert.equal(await status({ paymentMethod: 'free' }), 400);
    assert.equal(await status({ turfId: 'not-an-id' }), 404);
    assert.equal((await api.post('/api/bookings', null, bookingRequest(turf))).status, 401);
  });
});

test('one user cannot flood bookings', async () => {
  const flooder = await api.createUser();
  const statuses = await Promise.all(Array.from({ length: 32 }, () => book({ startTime: '03:00', endTime: '04:00' }, flooder.token)));
  assert.equal(statuses.filter((r) => r.status === 429).length, 2);
});

describe('owner bookings', () => {
  const block = (token, fields) => book({ paymentMethod: 'owner', bookingType: 'maintenance', notes: 'New nets', ...fields }, token);

  test('block a slot for free', async () => {
    const res = await block(owner.token);
    assert.equal(res.status, 201);
    const { totalAmount, paymentMethod, bookingType, notes } = res.body.booking;
    assert.deepEqual({ totalAmount, paymentMethod, bookingType, notes }, { totalAmount: 0, paymentMethod: 'owner', bookingType: 'maintenance', notes: 'New nets' });
    assert.equal((await book()).status, 409);
  });

  test('are only for the owner of that turf', async () => {
    const rival = await api.createUser('admin');
    assert.equal((await block(user.token)).status, 403);
    assert.equal((await block(rival.token)).status, 403);
    assert.equal((await block(owner.token, { bookingType: 'party' })).status, 400);
  });
});

describe('cancelling', () => {
  test('frees the slot and emails the customer', async () => {
    const { body } = await book();
    const res = await api.post(`/api/bookings/${body.booking.id}/cancel`, user.token, { reason: 'Rain' });
    assert.equal(res.status, 200);
    assert.equal(res.body.booking.bookingStatus, 'cancelled');
    assert.equal(res.body.booking.cancellationReason, 'Rain');
    assert.match(api.mail.inbox.at(-1).text, /Your booking is cancelled/);
    assert.equal((await book()).status, 201);
    assert.equal((await api.post(`/api/bookings/${body.booking.id}/cancel`, user.token)).status, 400);
  });

  test('is only for the person who booked, before the start', async () => {
    const { body } = await book();
    const stranger = await api.createUser();
    assert.equal((await api.post(`/api/bookings/${body.booking.id}/cancel`, stranger.token)).status, 404);
    await api.db.query('update bookings set booking_date = $2 where id = $1', [body.booking.id, indiaDate(-48)]);
    assert.equal((await api.post(`/api/bookings/${body.booking.id}/cancel`, user.token)).status, 400);
  });
});

test('owners see bookings for their own turfs only, users only their own', async () => {
  const rival = await api.createUser('admin');
  const rivalTurf = await api.createTurf(rival.id);
  const mine = (await book()).body.booking.id;
  const theirs = (await api.post('/api/bookings', user.token, bookingRequest(rivalTurf))).body.booking.id;

  const ids = async (path, token) => (await api.get(path, token)).body.bookings.map((b) => b.id);
  const ownerSees = await ids('/api/bookings', owner.token);
  assert.ok(ownerSees.includes(mine) && !ownerSees.includes(theirs));
  assert.deepEqual(await ids('/api/bookings', rival.token), [theirs]);
  assert.deepEqual(await ids('/api/bookings', (await api.createUser('admin')).token), []);
  assert.deepEqual(await ids('/api/bookings/mine', rival.token), []);
  assert.equal((await api.get('/api/bookings', user.token)).status, 403);
});
