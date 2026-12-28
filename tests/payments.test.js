import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { before, beforeEach, describe, test } from 'node:test';
import request from 'supertest';
import { bookingRequest, indiaDate, startTestApp, WEBHOOK_SECRET } from './helpers/testApp.js';

let api; let owner; let user; let turf;
before(async () => {
  api = await startTestApp();
  owner = await api.createUser('admin');
});
beforeEach(async () => { [turf, user] = [await api.createTurf(owner.id), await api.createUser()]; });

const order = (fields, token = user.token) =>
  api.post('/api/payments/create-booking-with-payment', token, bookingRequest(turf, fields));
const verify = (razorpayResponse, token = user.token) => api.post('/api/payments/verify', token, { razorpayResponse });
const cancel = (id) => api.post(`/api/bookings/${id}/cancel`, user.token);
const bookingsForTurf = async () => (await api.db.query('select * from bookings where turf_id = $1', [turf.id])).rows;
const paidBooking = async (fields) => {
  const payment = api.payments.pay((await order(fields)).body.orderId);
  return { payment, booking: (await verify(payment)).body.booking };
};
const webhook = (payment, { secret = WEBHOOK_SECRET, event = 'payment.captured' } = {}) => {
  const body = JSON.stringify({ event, payload: { payment: { entity: { id: payment.razorpay_payment_id, order_id: payment.razorpay_order_id } } } });
  return request(api.app).post('/api/payments/webhook')
    .set('Content-Type', 'application/json')
    .set('X-Razorpay-Signature', crypto.createHmac('sha256', secret).update(body).digest('hex'))
    .send(body);
};

describe('paying for a new booking', () => {
  test('charges the turf\'s price in paise and books only after payment', async () => {
    const { status, body } = await order({ totalAmount: 1 });
    assert.equal(status, 200);
    assert.equal(body.amount, 200000);
    assert.equal(body.key, 'rzp_test_key');
    assert.equal((await bookingsForTurf()).length, 0);

    const res = await verify(api.payments.pay(body.orderId));
    assert.equal(res.status, 200);
    assert.equal(res.body.booking.totalAmount, 2000);
    assert.equal(res.body.booking.paymentStatus, 'completed');
    assert.equal(res.body.booking.ownerSettlementStatus, 'pending');
    assert.match(api.mail.inbox.at(-1).text, /Payment received/);
  });

  test('works without a phone number', async () => {
    assert.ok((await paidBooking({ userPhone: undefined })).booking);
  });

  test('refuses forged, incomplete and unpaid payments', async () => {
    const payment = api.payments.pay((await order()).body.orderId, 'failed');
    assert.equal((await verify({ ...payment, razorpay_signature: 'ab'.repeat(32) })).status, 400);
    assert.equal((await verify({ ...payment, razorpay_signature: 'short' })).status, 400);
    assert.equal((await verify(undefined)).status, 400);
    assert.equal((await verify(payment)).status, 402);
    assert.equal((await bookingsForTurf()).length, 0);
  });

  test('refuses a payment made by someone else', async () => {
    const payment = api.payments.pay((await order()).body.orderId);
    const stranger = await api.createUser();
    assert.equal((await verify(payment, stranger.token)).status, 403);
  });

  test('collects a payment that was only authorised', async () => {
    const payment = api.payments.pay((await order()).body.orderId, 'authorized');
    assert.equal((await verify(payment)).status, 200);
    assert.equal(api.payments.payments.get(payment.razorpay_payment_id).status, 'captured');
  });

  test('makes one booking however often it is confirmed', async () => {
    const payment = api.payments.pay((await order()).body.orderId);
    const refundsBefore = api.payments.state.refundCalls;
    const results = await Promise.all([verify(payment), webhook(payment), verify(payment), webhook(payment)]);
    assert.deepEqual(results.map((r) => r.status), [200, 200, 200, 200]);
    assert.equal((await bookingsForTurf()).length, 1);
    assert.equal(api.payments.state.refundCalls, refundsBefore);
  });

  test('refunds the customer if the slot was taken while they were paying', async () => {
    const payment = api.payments.pay((await order()).body.orderId);
    await api.post('/api/bookings', user.token, bookingRequest(turf));
    const res = await verify(payment);
    assert.equal(res.status, 409);
    assert.match(res.body.message, /being refunded/);
    assert.equal(api.payments.payments.get(payment.razorpay_payment_id).status, 'refunded');
    assert.equal((await bookingsForTurf()).length, 1);
  });

  test('will not start a payment for a slot that is taken', async () => {
    await api.post('/api/bookings', user.token, bookingRequest(turf));
    assert.equal((await order()).status, 409);
  });
});

describe('Razorpay webhook', () => {
  test('books the slot when the customer closed the page after paying', async () => {
    const payment = api.payments.pay((await order()).body.orderId);
    assert.equal((await webhook(payment)).status, 200);
    const [row] = await bookingsForTurf();
    assert.equal(row.payment_status, 'completed');
    assert.equal(row.user_id, user.id);
  });

  test('refuses requests that Razorpay did not sign', async () => {
    const payment = api.payments.pay((await order()).body.orderId);
    assert.equal((await webhook(payment, { secret: 'guess' })).status, 400);
    assert.equal((await api.post('/api/payments/webhook', null, { event: 'payment.captured' })).status, 400);
    assert.equal((await bookingsForTurf()).length, 0);
  });

  test('ignores other events', async () => {
    const payment = api.payments.pay((await order()).body.orderId);
    assert.equal((await webhook(payment, { event: 'payment.failed' })).status, 200);
    assert.equal((await bookingsForTurf()).length, 0);
  });
});

describe('paying online for a cash booking', () => {
  const cashBooking = async () => (await api.post('/api/bookings', user.token, bookingRequest(turf))).body.booking;
  const payLater = (id, token = user.token) => api.post(`/api/payments/${id}/pay-later`, token);

  test('can be abandoned and tried again', async () => {
    const booking = await cashBooking();
    assert.equal((await payLater(booking.id)).status, 200);
    assert.equal((await api.booking(booking.id)).payment_method, 'cash');

    const { body } = await payLater(booking.id);
    assert.equal(body.paymentDetails.amount, 200000);
    const res = await verify(api.payments.pay(body.paymentDetails.orderId));
    assert.equal(res.body.booking.id, booking.id);
    assert.equal(res.body.booking.paymentStatus, 'completed');
    assert.equal(res.body.booking.paymentMethod, 'online');
    assert.equal(res.body.booking.ownerSettlementStatus, 'pending');
    assert.equal((await payLater(booking.id)).status, 400);
  });

  test('refunds a second payment for the same booking', async () => {
    const booking = await cashBooking();
    const [first, second] = [await payLater(booking.id), await payLater(booking.id)]
      .map((r) => api.payments.pay(r.body.paymentDetails.orderId));
    assert.equal((await verify(first)).status, 200);
    assert.equal((await verify(second)).status, 409);
    assert.equal(api.payments.payments.get(second.razorpay_payment_id).status, 'refunded');
    assert.equal(api.payments.payments.get(first.razorpay_payment_id).status, 'captured');
  });

  test('refunds a payment that arrives after cancelling', async () => {
    const booking = await cashBooking();
    const { body } = await payLater(booking.id);
    await cancel(booking.id);
    const payment = api.payments.pay(body.paymentDetails.orderId);
    assert.equal((await verify(payment)).status, 409);
    assert.equal(api.payments.payments.get(payment.razorpay_payment_id).status, 'refunded');
    assert.equal((await api.booking(booking.id)).booking_status, 'cancelled');
  });

  test('is only for the person who booked', async () => {
    const booking = await cashBooking();
    assert.equal((await payLater(booking.id, (await api.createUser()).token)).status, 404);
  });
});

describe('refunds', () => {
  test('return the money when cancelling in time', async () => {
    const { payment, booking } = await paidBooking();
    const res = await cancel(booking.id);
    assert.equal(res.status, 200);
    assert.equal(res.body.booking.paymentStatus, 'refunded');
    assert.equal(res.body.booking.refundAmount, 2000);
    assert.equal(api.payments.payments.get(payment.razorpay_payment_id).status, 'refunded');
    assert.match((await api.booking(booking.id)).razorpay_refund_id, /^rfnd_/);
    assert.match(api.mail.inbox.at(-1).text, /Refund: Rs. 2000/);
    assert.equal(res.body.booking.refundPending, false);
  });

  test('are sent once when cancel is pressed twice', async () => {
    const { booking } = await paidBooking();
    const before = api.payments.state.refundCalls;
    const statuses = (await Promise.all([cancel(booking.id), cancel(booking.id)])).map((r) => r.status);
    assert.equal(statuses.filter((s) => s === 200).length, 1);
    assert.equal(api.payments.state.refundCalls, before + 1);
  });

  test('stay pending if Razorpay refuses, until the super admin sends them', async () => {
    const admin = await api.createUser('superadmin');
    const pending = async () => (await api.get('/api/superadmin/pending-refunds', admin.token)).body.refunds;
    const retry = (id, token = admin.token) => api.post(`/api/superadmin/pending-refunds/${id}/retry`, token);
    const revenue = async () => Number((await api.get('/api/superadmin/overview', admin.token)).body.stats.totalRevenue);
    const revenueBefore = await revenue();
    const { payment, booking } = await paidBooking();
    try {
      api.payments.state.refundsFail = true;
      const res = await cancel(booking.id);
      assert.equal(res.status, 200);
      assert.equal(res.body.booking.bookingStatus, 'cancelled');
      assert.equal(res.body.booking.refundPending, true);
      assert.match(api.mail.inbox.at(-1).text, /Refund pending: Rs. 2000/);

      // The slot is free, the money is not counted as earned, and the record cannot be deleted
      assert.equal((await order()).status, 200);
      assert.equal(await revenue(), revenueBefore);
      assert.match((await api.del(`/api/turfs/${turf.id}`, owner.token)).body.message, /waiting for a refund/);

      const [refund] = await pending();
      assert.equal(refund.bookingId, booking.id);
      assert.equal(refund.amount, 2000);
      const refused = await retry(booking.id);
      assert.equal(refused.status, 502);
      assert.match(refused.body.message, /Refund could not be processed/);
      assert.equal((await pending()).length, 1);
    } finally { api.payments.state.refundsFail = false; }

    assert.equal((await retry(booking.id, owner.token)).status, 403);
    assert.equal((await api.get('/api/superadmin/pending-refunds', user.token)).status, 403);
    assert.equal((await retry(booking.id)).status, 200);
    assert.equal(api.payments.payments.get(payment.razorpay_payment_id).status, 'refunded');
    assert.equal((await api.booking(booking.id)).payment_status, 'refunded');
    assert.match(api.mail.inbox.at(-1).text, /Your refund has been sent[^]*Refund: Rs. 2000/);
    assert.deepEqual(await pending(), []);
    assert.equal((await retry(booking.id)).status, 409);
    await api.db.query("update profiles set role = 'user' where id = $1", [admin.id]); // only one super admin is allowed
  });

  test('are not given less than 2 hours before the start', async (t) => {
    const { booking } = await paidBooking();
    const start = new Date(Date.now() + 5.5 * 3600_000 + 60 * 60_000);
    const [date, time] = start.toISOString().split('T');
    if (time >= '23') return t.skip('A slot one hour from now would cross midnight');
    await api.db.query('update bookings set booking_date = $2, start_time = $3, end_time = $4 where id = $1', [booking.id, date, time.slice(0, 5), '23:59']);
    const before = api.payments.state.refundCalls;
    const res = await cancel(booking.id);
    assert.equal(res.status, 200);
    assert.equal(res.body.booking.refundAmount, 0);
    assert.equal(res.body.booking.paymentStatus, 'completed');
    assert.equal(api.payments.state.refundCalls, before);
  });

  test('a cancelled booking does not come back when its payment is replayed', async () => {
    const { payment, booking } = await paidBooking();
    await cancel(booking.id);
    const res = await verify(payment);
    assert.equal(res.body.booking.bookingStatus, 'cancelled');
    assert.equal((await bookingsForTurf()).length, 1);
  });
});

describe('paying turf owners', () => {
  let admin;
  before(async () => { admin = await api.createUser('superadmin'); });
  const transfer = async () => (await api.get('/api/superadmin/pending-transfers', admin.token)).body.transfers
    .find((t) => t.turfOwnerId === owner.id);
  const markPaid = (bookingIds) => api.post('/api/superadmin/mark-owner-paid', admin.token, { ownerId: owner.id, bookingIds });

  test('covers bookings past the refund deadline, once', async () => {
    const { booking: upcoming } = await paidBooking();
    const { booking: played } = await paidBooking({ startTime: '14:00', endTime: '15:00' });
    await api.db.query('update bookings set booking_date = $2 where id = $1', [played.id, indiaDate(-24)]);

    const due = await transfer();
    assert.deepEqual(due.bookings.map((b) => b.id), [played.id]);
    assert.equal(due.netAmount, 1000);
    assert.equal(due.turfOwnerEmail, owner.email);

    assert.equal((await markPaid([upcoming.id])).status, 409);
    const paid = await markPaid([played.id]);
    assert.equal(paid.body.actualAmount, 1000);
    assert.equal((await markPaid([played.id])).status, 409);
    assert.equal(await transfer(), undefined);
  });

  test('is only for the super admin', async () => {
    assert.equal((await api.get('/api/superadmin/pending-transfers', owner.token)).status, 403);
    assert.equal((await api.post('/api/superadmin/mark-owner-paid', user.token, {})).status, 403);
  });
});
