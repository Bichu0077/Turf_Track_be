// Booking dates and times are always Indian local time, whatever timezone the server runs in
const TURF_UTC_OFFSET = '+05:30';
const OFFSET_MS = 5.5 * 60 * 60 * 1000;
const MINUTES_IN_DAY = 24 * 60;

export const CANCELLATION_WINDOW_HOURS = 2;

/**
 * Convert time string to minutes
 */
export function timeToMinutes(t) {
  if (!t) return 0;
  const [h, m] = t.split(':').map(Number);
  return h * 60 + (m || 0);
}

/**
 * Convert an end time to minutes, treating 00:00 as the end of the day
 */
export function endTimeToMinutes(t) {
  return timeToMinutes(t) || MINUTES_IN_DAY;
}

/**
 * The moment a booking starts, or null if the date or time is invalid
 */
export function bookingStart(bookingDate, startTime) {
  if (!bookingDate || !startTime) return null;
  const hhmm = startTime.split(':').slice(0, 2).join(':');
  const start = new Date(`${bookingDate}T${hhmm}:00${TURF_UTC_OFFSET}`);
  return Number.isNaN(start.getTime()) ? null : start;
}

/**
 * Today's date (YYYY-MM-DD) at the turfs
 */
export function todayAtTurf(now = new Date()) {
  return dateAtTurf(now);
}

/**
 * The date (YYYY-MM-DD) at the turfs for a given moment
 */
export function dateAtTurf(value) {
  return new Date(new Date(value).getTime() + OFFSET_MS).toISOString().slice(0, 10);
}

/**
 * Check if a booking is still early enough to be cancelled with a refund
 */
export function canCancelBooking(bookingDate, startTime, now = new Date()) {
  const start = bookingStart(bookingDate, startTime);
  if (!start) return false;
  return start - now >= CANCELLATION_WINDOW_HOURS * 60 * 60 * 1000;
}

const isValidDate = (date) =>
  /^\d{4}-\d{2}-\d{2}$/.test(date) &&
  !Number.isNaN(Date.parse(date)) &&
  new Date(date).toISOString().slice(0, 10) === date;

/**
 * Validate a requested slot. Returns { error } or { start, end } in minutes.
 */
export function validateSlot({ date, startTime, endTime, operatingHours }, now = new Date()) {
  const time = /^([01]\d|2[0-3]):[0-5]\d$/;
  if (typeof date !== 'string' || !isValidDate(date)) return { error: 'Invalid date' };
  if (!time.test(startTime) || !(time.test(endTime) || endTime === '24:00')) return { error: 'Invalid time range' };

  const start = timeToMinutes(startTime);
  const end = endTimeToMinutes(endTime);
  if (end <= start || (end - start) % 60 !== 0) return { error: 'Invalid time range' };
  if (bookingStart(date, startTime) <= now) return { error: 'Cannot book a slot that has already started' };

  if (operatingHours?.open && operatingHours?.close) {
    const open = timeToMinutes(operatingHours.open);
    const close = timeToMinutes(operatingHours.close);
    const isOpen = close > open
      ? start >= open && end <= close
      : start >= open || end <= close; // open past midnight
    if (!isOpen) return { error: 'The turf is closed at the selected time' };
  }
  return { start, end };
}
