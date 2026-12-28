import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import { bookingRequest, startTestApp } from './helpers/testApp.js';

let api; let admin; let owner; let user;
before(async () => {
  api = await startTestApp();
  [admin, owner, user] = [await api.createUser('superadmin'), await api.createUser('admin'), await api.createUser()];
  const turf = await api.createTurf(owner.id, { name: 'Arena, "North"' });
  for (const [startTime, endTime, userName] of [['08:00', '09:00', 'Asha'], ['09:00', '10:00', 'Ravi'], ['10:00', '11:00', '=cmd()']]) {
    const res = await api.post('/api/bookings', user.token, bookingRequest(turf, { startTime, endTime, userName }));
    assert.equal(res.status, 201);
  }
  await api.db.query("update bookings set payment_status = 'completed' where user_name = 'Asha'");
});
const get = (path) => api.get(`/api/superadmin${path}`, admin.token);

test('every page is closed to owners and customers', async () => {
  for (const path of ['/overview', '/bookings', '/payments', '/turfs', '/users', '/activity-logs', '/export/users']) {
    assert.equal((await api.get(`/api/superadmin${path}`, owner.token)).status, 403, path);
    assert.equal((await api.get(`/api/superadmin${path}`)).status, 401, path);
  }
});

test('the overview adds up', async () => {
  const { stats } = (await get('/overview')).body;
  assert.deepEqual(stats, {
    totalBookings: 3, todayBookings: 3, totalRevenue: '1000.00', todayRevenue: '1000.00',
    activeTurfs: 1, totalUsers: 2, turfOwners: 1, regularUsers: 1,
  });
});

describe('lists', () => {
  test('report the real total across pages', async () => {
    const { bookings, pagination } = (await get('/bookings?limit=2')).body;
    assert.equal(bookings.length, 2);
    assert.deepEqual(pagination, { page: 1, limit: 2, total: 3, totalPages: 2 });
    const beyond = await get('/bookings?limit=2&page=9');
    assert.equal(beyond.status, 200);
    assert.deepEqual(beyond.body.bookings, []);
  });

  test('can be searched, including with punctuation', async () => {
    assert.equal((await get('/bookings?search=ravi')).body.bookings.length, 1);
    for (const search of ['a,b', '(', '%', '"', 'x),user_name.neq.(y']) {
      assert.equal((await get(`/bookings?search=${encodeURIComponent(search)}`)).status, 200, search);
    }
  });

  test('payments, turfs and users have the details shown on screen', async () => {
    assert.equal((await get('/payments')).body.payments.length, 1);
    assert.equal((await get('/turfs')).body.turfs[0].ownerEmail, owner.email);
    const { users } = (await get('/users?role=admin')).body;
    assert.deepEqual(users.map((u) => u.email), [owner.email]);
  });
});

test('all four exports download, with formulas disarmed', async () => {
  for (const type of ['bookings', 'payments', 'turfs', 'users']) {
    const res = await get(`/export/${type}`);
    assert.equal(res.status, 200, type);
    assert.match(res.headers['content-type'], /text\/csv/);
  }
  const { text } = await get('/export/bookings');
  assert.ok(text.includes('"Arena, ""North"""'));
  assert.ok(text.includes("'=cmd()"));
  assert.equal((await get('/export/constructor')).status, 400);
  assert.equal((await get('/activity-logs')).body.activities[0].type, 'superadmin_export_data');
});
