import { supabaseAdmin } from '../config/database.js';
import { razorpay } from '../config/razorpay.js';
import { insertBooking } from './bookingService.js';

const toPaise = (rupees) => Math.round(Number(rupees) * 100);

// Razorpay errors are plain objects, so give them a message that shows up in logs
const razorpayError = (action, err) =>
  new Error(`Razorpay ${action} failed: ${err?.error?.description || err?.message || 'unknown error'}`);

/**
 * Create a Razorpay order and the details the checkout window needs.
 * Amounts sent to the checkout window are in paise, like the order itself.
 */
export async function createOrder({ rupees, receipt, notes, description, prefill }) {
  let order;
  try {
    order = await razorpay.orders.create({
      amount: toPaise(rupees),
      currency: 'INR',
      receipt: receipt.slice(0, 40),
      notes,
    });
  } catch (err) {
    throw razorpayError('order', err);
  }
  return {
    orderId: order.id,
    amount: order.amount,
    currency: order.currency,
    key: razorpay.key_id,
    name: 'TurfTrack',
    description,
    image: '/logo.png',
    prefill,
    theme: { color: '#16a34a' },
  };
}

/**
 * Refund a payment in full. Safe to call twice: a payment that has already
 * been refunded counts as success. Returns the refund id, if known.
 */
export async function refundPayment(paymentId, reason) {
  try {
    const refund = await razorpay.payments.refund(paymentId, { speed: 'normal', notes: { reason } });
    return refund.id;
  } catch (err) {
    const payment = await razorpay.payments.fetch(paymentId).catch(() => null);
    if (payment && Number(payment.amount_refunded) >= Number(payment.amount)) return null;
    throw razorpayError('refund', err);
  }
}

/**
 * Send back the money for a cancelled booking and mark it as refunded.
 * Throws if Razorpay refuses, for example because the account balance is too
 * low. The booking then stays a pending refund, which the super admin can retry.
 */
export async function refundBooking(booking) {
  const refundId = booking.razorpay_payment_id
    ? await refundPayment(booking.razorpay_payment_id, 'Booking cancelled by customer')
    : null;
  const changes = { payment_status: 'refunded', ...(refundId ? { razorpay_refund_id: refundId } : {}) };
  const { error } = await supabaseAdmin.from('bookings').update(changes).eq('id', booking.id);
  // The money is already on its way back, so this must not be reported as a failure
  if (error) console.error(`Booking ${booking.id} was refunded (${refundId}) but not marked as refunded:`, error);
  return { ...booking, ...changes };
}

// A payment can be authorised but not collected; Razorpay returns that money after a few days
async function ensureCaptured(paymentId, order) {
  let payment;
  try {
    payment = await razorpay.payments.fetch(paymentId);
    if (payment.status === 'authorized') {
      payment = await razorpay.payments.capture(paymentId, payment.amount, payment.currency);
    }
  } catch (err) {
    // The webhook and the browser can both try to collect the same payment
    payment = await razorpay.payments.fetch(paymentId).catch(() => null);
    if (payment?.status !== 'captured') throw razorpayError('capture', err);
  }
  if (payment.order_id !== order.id) return { status: 400, message: 'Payment does not match the order' };
  if (payment.status === 'refunded') return { status: 409, message: 'This payment has already been refunded' };
  if (payment.status !== 'captured') return { status: 402, message: 'Payment has not been completed' };
  return null;
}

async function findByOrder(orderId) {
  const { data, error } = await supabaseAdmin
    .from('bookings').select('*').eq('razorpay_order_id', orderId).limit(1);
  if (error) throw error;
  return data[0] || null;
}

/**
 * Turn a paid order into a booking. Called by both the browser and the Razorpay
 * webhook, in any order and any number of times, and always gives one booking.
 * Returns { booking, isNew } or { status, message }.
 */
export async function fulfilOrder(orderId, paymentId, userId = null) {
  let order;
  try {
    order = await razorpay.orders.fetch(orderId);
  } catch (err) {
    throw razorpayError('order lookup', err);
  }
  const notes = order.notes || {};
  if (userId && notes.userId !== userId) return { status: 403, message: 'This payment belongs to another account' };

  return notes.type === 'new_booking'
    ? fulfilNewBooking(order, notes, paymentId)
    : fulfilExistingBooking(order, notes, paymentId);
}

async function fulfilNewBooking(order, notes, paymentId) {
  const existing = await findByOrder(order.id);
  if (existing) return { booking: existing, isNew: false };

  const problem = await ensureCaptured(paymentId, order);
  if (problem) return problem;

  const amount = Number(order.amount) / 100;
  const { booking, error, conflict } = await insertBooking({
    turf_id: notes.turfId,
    turf_name: notes.turfName,
    user_id: notes.userId,
    user_name: notes.userName,
    user_email: notes.userEmail,
    user_phone: notes.userPhone,
    booking_date: notes.bookingDate,
    start_time: notes.startTime,
    end_time: notes.endTime,
    total_amount: amount,
    payment_status: 'completed',
    payment_method: 'online',
    razorpay_order_id: order.id,
    razorpay_payment_id: paymentId,
    payout_amount: amount,
    owner_settlement_status: 'pending',
  });
  if (booking) return { booking, isNew: true };

  // The webhook or the browser may have saved this same booking a moment earlier
  const saved = await findByOrder(order.id);
  if (saved) return { booking: saved, isNew: false };

  console.error(`Could not save a booking for order ${order.id}; refunding:`, error.message);
  await refundPayment(paymentId, conflict ? 'Slot no longer available' : 'Booking could not be saved');
  return conflict
    ? { status: 409, message: 'This slot was just booked by someone else. Your payment is being refunded.' }
    : { status: 500, message: 'Your booking could not be saved. Your payment is being refunded.' };
}

async function fulfilExistingBooking(order, notes, paymentId) {
  const load = async () => {
    const { data, error } = await supabaseAdmin
      .from('bookings').select('*').eq('id', notes.bookingId).maybeSingle();
    if (error) throw error;
    return data;
  };
  const alreadyDone = (b) => b?.razorpay_payment_id === paymentId;

  const current = await load();
  if (alreadyDone(current)) return { booking: current, isNew: false };

  const problem = await ensureCaptured(paymentId, order);
  if (problem) return problem;

  const { data: updated, error } = await supabaseAdmin
    .from('bookings')
    .update({
      payment_status: 'completed',
      payment_method: 'online',
      razorpay_order_id: order.id,
      razorpay_payment_id: paymentId,
      payout_amount: Number(order.amount) / 100,
      owner_settlement_status: 'pending',
    })
    .eq('id', notes.bookingId)
    .eq('payment_status', 'pending')
    .eq('booking_status', 'confirmed')
    .select('*')
    .maybeSingle();
  if (error) throw error;
  if (updated) return { booking: updated, isNew: true };

  const latest = await load();
  if (alreadyDone(latest)) return { booking: latest, isNew: false };

  // Cancelled, deleted or already paid some other way while the customer was paying
  await refundPayment(paymentId, 'Booking no longer awaiting payment');
  return { status: 409, message: 'This booking is no longer awaiting payment. Your payment is being refunded.' };
}
