import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import request from 'supertest';
import { bookingRequest, indiaDate, startTestApp } from './helpers/testApp.js';

let api; let owner; let user;
before(async () => {
  api = await startTestApp();
  [owner, user] = [await api.createUser('admin'), await api.createUser()];
});

const form = (fields = {}) => ({
  name: 'City Turf',
  location: { address: 'Kochi, Kerala', latitude: 9.93, longitude: 76.26 },
  description: 'Five-a-side',
  images: ['data:image/jpeg;base64,AAAA', 'data:image/jpeg;base64,BBBB'],
  pricePerHour: 900,
  operatingHours: { open: '06:00', close: '22:00' },
  amenities: ['Parking', ' '],
  ...fields,
});
const create = async (fields) => (await api.post('/api/turfs', owner.token, form(fields))).body.turf;

describe('managing turfs', () => {
  test('owners can add one', async () => {
    const turf = await create();
    assert.equal(turf.owner, owner.id);
    assert.deepEqual(turf.amenities, ['Parking']);
    assert.equal(turf.locationCoordinates.latitude, 9.93);
    assert.equal((await api.get(`/api/turfs/${turf.id}`)).body.turf.name, 'City Turf');
  });

  test('customers cannot', async () => {
    assert.equal((await api.post('/api/turfs', user.token, form())).status, 403);
  });

  test('invalid details are refused', async () => {
    for (const fields of [
      { pricePerHour: -5 }, { pricePerHour: 'abc' }, { name: ' ' }, { operatingHours: { open: '6am', close: '22:00' } },
      { operatingHours: { open: '09:00', close: '09:00' } }, { images: ['data:text/html;base64,AAAA'] }, { location: {} },
    ]) assert.equal((await api.post('/api/turfs', owner.token, form(fields))).status, 400, JSON.stringify(fields));
  });

  test('editing keeps the description, images and map position that were not sent', async () => {
    const turf = await create();
    const res = await api.put(`/api/turfs/${turf.id}`, owner.token, {
      name: 'Renamed', location: 'Kochi, Kerala', pricePerHour: 950, operatingHours: { open: '07:00', close: '21:00' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.turf.name, 'Renamed');
    assert.equal(res.body.turf.description, 'Five-a-side');
    assert.equal(res.body.turf.images.length, 2);
    assert.equal(res.body.turf.locationCoordinates.longitude, 76.26);
    assert.ok(res.body.turf.updatedAt > turf.updatedAt);
  });

  test('another owner cannot edit or delete it', async () => {
    const turf = await create();
    const rival = await api.createUser('admin');
    assert.equal((await api.put(`/api/turfs/${turf.id}`, rival.token, form())).status, 403);
    assert.equal((await api.del(`/api/turfs/${turf.id}`, rival.token)).status, 403);
  });

  test('cannot be deleted while customers are due to play', async () => {
    const turf = await create();
    const { body } = await api.post('/api/bookings', user.token, bookingRequest(turf));
    assert.equal((await api.del(`/api/turfs/${turf.id}`, owner.token)).status, 409);
    await api.post(`/api/bookings/${body.booking.id}/cancel`, user.token);
    assert.equal((await api.del(`/api/turfs/${turf.id}`, owner.token)).status, 200);
    assert.equal((await api.get(`/api/turfs/${turf.id}`)).status, 404);
  });
});

describe('finding turfs', () => {
  test('the list has only the cover image, the turf page has all', async () => {
    const turf = await create();
    const listed = (await api.get('/api/turfs/public')).body.turfs.find((t) => t.id === turf.id);
    assert.equal(listed.images.length, 1);
    assert.equal((await api.get(`/api/turfs/${turf.id}`)).body.turf.images.length, 2);
  });

  test('searching nearby leaves out turfs that are far away or have no position', async () => {
    const near = await create();
    const far = await create({ location: { address: 'Delhi', latitude: 28.6, longitude: 77.2 } });
    const unknown = await create({ location: 'Somewhere' });
    const ids = (await api.get('/api/turfs/public?lat=9.95&lon=76.27&radius=10')).body.turfs.map((t) => t.id);
    assert.ok(ids.includes(near.id));
    assert.ok(!ids.includes(far.id) && !ids.includes(unknown.id));
  });

  test('availability lists each booked hour', async () => {
    const turf = await create();
    await api.post('/api/bookings', user.token, bookingRequest(turf));
    const res = await api.get(`/api/turfs/${turf.id}/availability?date=${indiaDate(120)}`);
    assert.deepEqual(res.body.bookedTimes, ['10:00', '11:00']);
    assert.equal((await api.get(`/api/turfs/${turf.id}/availability?date=soon`)).status, 400);
    assert.equal((await api.get(`/api/turfs/nope/availability?date=${indiaDate()}`)).status, 404);
  });
});

test('bad requests and unknown routes get clear answers', async () => {
  const broken = await request(api.app).post('/api/auth/login').set('Content-Type', 'application/json').send('{oops');
  assert.equal(broken.status, 400);
  assert.equal((await api.get('/api/nope')).status, 404);
  assert.equal((await api.get('/')).body.ok, true);
  assert.equal((await api.get('/')).headers['x-powered-by'], undefined);
});
