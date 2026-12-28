import express from 'express';
import { supabaseAdmin } from '../config/database.js';
import { auth } from '../middleware/auth.js';
import { bookingLimit } from '../middleware/rateLimits.js';
import { mapBookingRowToApi } from '../mappers/bookingMapper.js';
import { insertBooking, prepareBooking } from '../services/bookingService.js';
import { sendBookingEmail } from '../services/emailService.js';
import { refundPayment } from '../services/paymentService.js';
import { bookingStart, canCancelBooking } from '../utils/timeUtils.js';

const router = express.Router();
const OWNER_BOOKING_TYPES = ['owner', 'maintenance', 'event'];

// Get current user's bookings
router.get('/mine', auth(), async (req, res) => {
  try {
    const { data, error } = await supabaseAdmin
      .from('bookings')
      .select('*')
      .eq('user_id', req.user.sub)
      .order('created_at', { ascending: false });
    if (error) return res.status(400).json({ message: error.message });
    res.json({ bookings: data.map((row) => mapBookingRowToApi(row)) });
  } catch (e) {
    console.error('Error fetching my bookings:', e);
    res.status(500).json({ message: 'Server error' });
  }
});

// Turf owners see bookings for their own turfs; the super admin sees all of them
router.get('/', auth('admin'), async (req, res) => {
  try {
    let query = supabaseAdmin.from('bookings').select('*').order('created_at', { ascending: false });
    if (req.user.role !== 'superadmin') {
      const { data: turfs, error } = await supabaseAdmin.from('turfs').select('id').eq('owner', req.user.sub);
      if (error) return res.status(400).json({ message: error.message });
      if (turfs.length === 0) return res.json({ bookings: [] });
      query = query.in('turf_id', turfs.map((t) => t.id));
    }
    const { data, error } = await query;
    if (error) return res.status(400).json({ message: error.message });
    res.json({ bookings: data.map((row) => mapBookingRowToApi(row)) });
  } catch (e) {
    console.error('Error fetching bookings:', e);
    res.status(500).json({ message: 'Server error' });
  }
});

// Create a booking paid in cash, or block a slot as the turf's owner
router.post('/', auth(), bookingLimit, async (req, res) => {
  try {
    const body = req.body || {};
    const { paymentMethod = 'cash', bookingType = 'owner', notes } = body;
    if (paymentMethod === 'online') {
      return res.status(400).json({ message: 'Online bookings must be paid for first' });
    }
    if (!['cash', 'owner'].includes(paymentMethod)) {
      return res.status(400).json({ message: 'Invalid payment method' });
    }

    const { error, turf, total } = await prepareBooking(body);
    if (error) return res.status(error.status).json({ message: error.message });

    const row = {
      turf_id: turf.id,
      turf_name: turf.name,
      user_id: req.user.sub,
      user_name: body.userName,
      user_email: body.userEmail,
      user_phone: body.userPhone,
      booking_date: body.date,
      start_time: body.startTime,
      end_time: body.endTime,
      total_amount: total,
      payment_status: 'pending',
      payment_method: 'cash',
      // Cash goes straight to the owner, so there is nothing to pay out
      owner_settlement_status: 'completed',
    };
    if (paymentMethod === 'owner') {
      if (turf.owner !== req.user.sub) {
        return res.status(403).json({ message: 'Only the owner can block slots on this turf' });
      }
      if (!OWNER_BOOKING_TYPES.includes(bookingType)) {
        return res.status(400).json({ message: 'Invalid booking type' });
      }
      Object.assign(row, {
        total_amount: 0,
        payment_status: 'completed',
        payment_method: 'owner',
        booking_type: bookingType,
        notes: notes ? String(notes).slice(0, 500) : null,
      });
    }

    const result = await insertBooking(row);
    if (result.conflict) return res.status(409).json({ message: 'Selected time overlaps an existing booking' });
    if (result.error) throw result.error;

    if (paymentMethod === 'cash') await sendBookingEmail(result.booking, 'confirmed');
    res.status(201).json({ booking: mapBookingRowToApi(result.booking) });
  } catch (e) {
    console.error('Error creating booking:', e);
    res.status(500).json({ message: 'Server error' });
  }
});

// Cancel booking, refunding online payments made in time
router.post('/:id/cancel', auth(), bookingLimit, async (req, res) => {
  try {
    const { data: booking } = await supabaseAdmin
      .from('bookings')
      .select('*')
      .eq('id', req.params.id)
      .eq('user_id', req.user.sub)
      .maybeSingle();
    if (!booking) return res.status(404).json({ message: 'Booking not found' });
    if (booking.booking_status === 'cancelled') {
      return res.status(400).json({ message: 'Booking is already cancelled' });
    }
    const start = bookingStart(booking.booking_date, booking.start_time);
    if (!start || start <= new Date()) {
      return res.status(400).json({ message: 'Cannot cancel past or invalid bookings' });
    }

    const refundDue = booking.payment_status === 'completed' && canCancelBooking(booking.booking_date, booking.start_time)
      ? Number(booking.total_amount)
      : 0;

    // Only one request can win this update, so a double click cannot refund twice.
    // Checking the payment status too means a payment arriving now is not missed.
    const { data: cancelled, error: cancelError } = await supabaseAdmin
      .from('bookings')
      .update({
        booking_status: 'cancelled',
        cancelled_at: new Date().toISOString(),
        cancellation_reason: req.body?.reason ? String(req.body.reason).slice(0, 500) : null,
        refund_amount: refundDue,
      })
      .eq('id', booking.id)
      .eq('booking_status', booking.booking_status)
      .eq('payment_status', booking.payment_status)
      .select('*')
      .maybeSingle();
    if (cancelError) throw cancelError;
    if (!cancelled) return res.status(409).json({ message: 'This booking has just changed. Please refresh and try again.' });

    let result = cancelled;
    if (refundDue > 0) {
      let refundId = null;
      if (booking.razorpay_payment_id) {
        try {
          refundId = await refundPayment(booking.razorpay_payment_id, 'Booking cancelled by customer');
        } catch (refundError) {
          console.error(`Refund failed for booking ${booking.id}:`, refundError);
          const { error: undoError } = await supabaseAdmin
            .from('bookings')
            .update({ booking_status: booking.booking_status, cancelled_at: null, cancellation_reason: null, refund_amount: null })
            .eq('id', booking.id);
          if (undoError) console.error(`Booking ${booking.id} is cancelled but still needs a manual refund:`, undoError);
          return res.status(502).json({ message: 'The refund could not be started, so your booking was not cancelled. Please try again.' });
        }
      }
      const { data: refunded, error: statusError } = await supabaseAdmin
        .from('bookings')
        .update({ payment_status: 'refunded', ...(refundId ? { razorpay_refund_id: refundId } : {}) })
        .eq('id', booking.id)
        .select('*')
        .single();
      // The money is already on its way back, so this must not be reported as a failure
      if (statusError) console.error(`Booking ${booking.id} was refunded (${refundId}) but not marked as refunded:`, statusError);
      else result = refunded;
    }

    await sendBookingEmail(result, 'cancelled');
    res.json({ booking: mapBookingRowToApi(result) });
  } catch (error) {
    console.error('Error cancelling booking:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

export default router;
