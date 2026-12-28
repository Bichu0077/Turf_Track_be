import { supabaseAdmin } from '../config/database.js';
import { isValidEmail } from './authService.js';
import { calculateBookingTotal } from '../utils/paymentUtils.js';
import { endTimeToMinutes, timeToMinutes, validateSlot } from '../utils/timeUtils.js';

export const TENTATIVE_MINUTES = 15;
const SLOT_TAKEN = { status: 409, message: 'Selected time overlaps an existing booking' };

const isText = (value, max) => typeof value === 'string' && value.trim() !== '' && value.length <= max;

// 23P01: overlaps a confirmed booking, 23505: the payment is already used
export const isConflict = (error) => ['23P01', '23505'].includes(error?.code);

/**
 * Check a booking request and work out its price.
 * Returns { error: { status, message } } or { turf, slot, total }.
 */
export async function prepareBooking(body) {
  const { turfId, date, startTime, endTime, userName, userEmail, userPhone } = body;
  if (!turfId || !date || !startTime || !endTime || !userName || !userEmail) {
    return { error: { status: 400, message: 'Missing required fields' } };
  }
  // Razorpay limits each order note to 256 characters
  if (!isText(userName, 100) || !isValidEmail(userEmail) ||
      (userPhone && !isText(userPhone, 20))) {
    return { error: { status: 400, message: 'Invalid contact details' } };
  }

  const { data: turf, error: turfError } = await supabaseAdmin
    .from('turfs')
    .select('id, name, owner, operating_hours, price_per_hour')
    .eq('id', turfId)
    .maybeSingle();
  if (turfError && turfError.code !== '22P02') throw turfError;
  if (!turf) return { error: { status: 404, message: 'Turf not found' } };

  const slot = validateSlot({ date, startTime, endTime, operatingHours: turf.operating_hours });
  if (slot.error) return { error: { status: 400, message: slot.error } };

  if (!(await isSlotFree(turfId, date, slot))) return { error: SLOT_TAKEN };

  // The price always comes from the turf's rate, never from the client
  const total = calculateBookingTotal(turf.price_per_hour, slot.start, slot.end);
  if (total === null) return { error: { status: 400, message: 'This turf does not have a valid price' } };

  return { turf, slot, total };
}

async function isSlotFree(turfId, date, { start, end }) {
  const { data, error } = await supabaseAdmin
    .from('bookings')
    .select('start_time, end_time, booking_status, created_at')
    .eq('turf_id', turfId)
    .eq('booking_date', date)
    .neq('booking_status', 'cancelled');
  if (error) throw error;

  const tentativeCutoff = Date.now() - TENTATIVE_MINUTES * 60 * 1000;
  return !data.some((b) => {
    if (b.booking_status === 'tentative' && Date.parse(b.created_at) < tentativeCutoff) return false;
    return start < endTimeToMinutes(b.end_time) && end > timeToMinutes(b.start_time);
  });
}

/**
 * Save a confirmed booking. The database rejects overlaps, which covers two
 * people booking the same slot at the same moment.
 * Returns { booking } or { error, conflict }.
 */
export async function insertBooking(row) {
  const { data, error } = await supabaseAdmin
    .from('bookings')
    .insert({
      ...row,
      user_phone: row.user_phone || '',
      // Midnight has to be stored as the end of the day, not its start
      end_time: endTimeToMinutes(row.end_time) === 24 * 60 ? '24:00' : row.end_time,
      booking_status: 'confirmed',
    })
    .select('*')
    .single();
  return error ? { error, conflict: isConflict(error) } : { booking: data };
}
