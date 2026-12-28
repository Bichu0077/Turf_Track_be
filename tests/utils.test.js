import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { calculateBookingTotal } from '../src/utils/paymentUtils.js';
import { toCsv } from '../src/utils/csv.js';
import { getImageProblem } from '../src/utils/imageUtils.js';
import { buildSearchFilter, getPagination } from '../src/utils/searchUtils.js';
import { bookingStart, canCancelBooking, todayAtTurf, validateSlot } from '../src/utils/timeUtils.js';

describe('booking times', () => {
  const now = new Date('2030-01-10T06:30:00Z'); // 12:00 in India
  const slot = (fields) => validateSlot({
    date: '2030-01-10', startTime: '15:00', endTime: '16:00', operatingHours: { open: '06:00', close: '23:00' }, ...fields,
  }, now);

  test('are read as Indian time on a server in any timezone', () => {
    assert.equal(bookingStart('2030-01-10', '18:00').toISOString(), '2030-01-10T12:30:00.000Z');
    assert.equal(todayAtTurf(new Date('2030-01-10T20:00:00Z')), '2030-01-11');
  });

  test('can be cancelled with a refund until exactly 2 hours before', () => {
    assert.equal(canCancelBooking('2030-01-10', '14:00', now), true);
    assert.equal(canCancelBooking('2030-01-10', '13:59', now), false);
    assert.equal(canCancelBooking('2030-01-10', 'nonsense', now), false);
  });

  test('accept valid slots, including one that ends at midnight', () => {
    assert.deepEqual(slot(), { start: 900, end: 960 });
    assert.deepEqual(slot({ startTime: '22:00', endTime: '00:00', operatingHours: { open: '06:00', close: '00:00' } }), { start: 1320, end: 1440 });
    assert.ok(!slot({ startTime: '23:00', endTime: '00:00', operatingHours: { open: '18:00', close: '02:00' } }).error);
  });

  for (const [name, fields] of Object.entries({
    'a slot that has started': { startTime: '12:00', endTime: '13:00' },
    'a past date': { date: '2030-01-09' },
    'a date that does not exist': { date: '2030-02-30' },
    'a malformed date': { date: '10/01/2030' },
    'a malformed time': { startTime: '9am' },
    'an end before the start': { startTime: '17:00', endTime: '16:00' },
    'part of an hour': { endTime: '15:30' },
    'a slot after closing': { startTime: '22:00', endTime: '00:00' },
  })) test(`reject ${name}`, () => assert.ok(slot(fields).error));
});

test('totals come from the hourly rate', () => {
  assert.equal(calculateBookingTotal('1200', 600, 720), 2400);
  assert.equal(calculateBookingTotal(0, 600, 720), null);
  assert.equal(calculateBookingTotal('free', 600, 720), null);
});

test('CSV quotes special characters and disarms formulas', () => {
  const csv = toCsv([{ Name: '=HYPERLINK("x")', Note: 'a\nb, "c"', Amount: -5, Empty: null }]);
  assert.equal(csv, 'Name,Note,Amount,Empty\n"\'=HYPERLINK(""x"")","a\nb, ""c""",-5,');
});

test('search text cannot change the query', () => {
  assert.equal(buildSearchFilter('a),role.eq.admin', ['name']), 'name.ilike.%a  role.eq.admin%');
  assert.equal(buildSearchFilter('(,)', ['name']), null);
});

test('pagination stays within bounds', () => {
  assert.deepEqual(getPagination({ page: '-3', limit: '9999' }), { page: 1, limit: 100, from: 0, to: 99 });
  assert.deepEqual(getPagination({ page: '2', limit: '10' }), { page: 2, limit: 10, from: 10, to: 19 });
});

test('images must be web links or uploads within the size limit', () => {
  assert.equal(getImageProblem('https://example.com/a.jpg', 1), null);
  assert.equal(getImageProblem('data:image/png;base64,AAAA', 1), null);
  assert.match(getImageProblem('data:image/svg+xml;base64,AAAA', 1), /must be/);
  assert.match(getImageProblem('javascript:alert(1)', 1), /must be/);
  assert.match(getImageProblem(`data:image/png;base64,${'A'.repeat(1_500_000)}`, 1), /too large/);
});
