import crypto from 'crypto';
import express from 'express';
import { supabaseAdmin } from '../config/database.js';
import { razorpay } from '../config/razorpay.js';
import { auth } from '../middleware/auth.js';
import { bookingLimit } from '../middleware/rateLimits.js';
import { mapBookingRowToApi } from '../mappers/bookingMapper.js';
import { prepareBooking } from '../services/bookingService.js';
import { sendBookingEmail } from '../services/emailService.js';
import { createOrder, fulfilOrder } from '../services/paymentService.js';
import { verifyRazorpaySignature } from '../utils/paymentUtils.js';

const router = express.Router();

const requireRazorpay = (req, res, next) =>
  razorpay ? next() : res.status(503).json({ message: 'Payment service unavailable' });

// Razorpay calls this when money arrives, so a booking is still made if the
// customer closes the page straight after paying
router.post('/webhook', requireRazorpay, async (req, res) => {
  const secret = process.env.RAZORPAY_WEBHOOK_SECRET;
  if (!secret) return res.status(503).json({ message: 'Webhook is not configured' });

  const expected = crypto.createHmac('sha256', secret).update(req.rawBody || '').digest();
  const received = Buffer.from(String(req.headers['x-razorpay-signature'] || ''), 'hex');
  if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
    return res.status(400).json({ message: 'Invalid signature' });
  }

  const payment = req.body?.payload?.payment?.entity;
  if (req.body.event !== 'payment.captured' || !payment?.order_id) return res.json({ ok: true });

  try {
    const result = await fulfilOrder(payment.order_id, payment.id);
    if (result.isNew) await sendBookingEmail(result.booking, 'confirmed');
    res.json({ ok: true });
  } catch (e) {
    // Any error status makes Razorpay try again later
    console.error('Webhook error:', e);
    res.status(500).json({ message: 'Could not process the payment' });
  }
});

// Create a Razorpay order for a new booking. The booking is saved once it is paid.
router.post('/create-booking-with-payment', requireRazorpay, auth(), bookingLimit, async (req, res) => {
  try {
    const body = req.body || {};
    const { error, turf, total } = await prepareBooking(body);
    if (error) return res.status(error.status).json({ message: error.message });

    const { date, startTime, endTime, userName, userEmail, userPhone } = body;
    const details = await createOrder({
      rupees: total,
      receipt: `new_${Date.now()}`,
      description: `Booking for ${turf.name}`,
      prefill: { name: userName, email: userEmail, contact: userPhone || '' },
      notes: {
        type: 'new_booking',
        turfId: turf.id,
        turfName: turf.name.slice(0, 200),
        userId: req.user.sub,
        userName,
        userEmail,
        userPhone: userPhone || '',
        bookingDate: date,
        startTime,
        endTime,
      },
    });
    res.json(details);
  } catch (error) {
    console.error('Error creating payment order:', error);
    res.status(500).json({ message: 'Failed to create payment order' });
  }
});

// Create a Razorpay order for a booking that has not been paid yet
async function payForBooking(req, res) {
  try {
    const bookingId = req.params.id || req.body?.bookingId;
    if (!bookingId) return res.status(400).json({ message: 'Missing bookingId' });

    const { data: booking } = await supabaseAdmin
      .from('bookings')
      .select('*')
      .eq('id', bookingId)
      .eq('user_id', req.user.sub)
      .maybeSingle();
    if (!booking) return res.status(404).json({ message: 'Booking not found' });
    if (booking.booking_status !== 'confirmed') {
      return res.status(400).json({ message: 'Cannot pay for a cancelled booking' });
    }
    if (booking.payment_status !== 'pending') {
      return res.status(400).json({ message: 'Payment already completed' });
    }

    const paymentDetails = await createOrder({
      rupees: booking.total_amount,
      receipt: `bk_${Date.now()}_${booking.id.slice(-8)}`,
      description: `Turf booking for ${booking.turf_name}`,
      prefill: { name: booking.user_name, email: booking.user_email, contact: booking.user_phone || '' },
      notes: { type: 'existing_booking', bookingId: booking.id, userId: req.user.sub },
    });
    res.json({ paymentDetails });
  } catch (error) {
    console.error('Error creating payment order:', error);
    res.status(500).json({ message: 'Failed to create payment order' });
  }
}
router.post('/create-order', requireRazorpay, auth(), payForBooking);
router.post('/:id/pay-later', requireRazorpay, auth(), payForBooking);

// Confirm a payment made in the checkout window
router.post('/verify', requireRazorpay, auth(), async (req, res) => {
  try {
    const { razorpay_order_id: orderId, razorpay_payment_id: paymentId, razorpay_signature: signature } =
      req.body?.razorpayResponse || {};
    if (!orderId || !paymentId || !signature) {
      return res.status(400).json({ message: 'Missing payment verification data' });
    }
    if (!verifyRazorpaySignature(orderId, paymentId, signature)) {
      return res.status(400).json({ message: 'Invalid payment signature' });
    }

    const result = await fulfilOrder(orderId, paymentId, req.user.sub);
    if (!result.booking) return res.status(result.status).json({ message: result.message });

    if (result.isNew) await sendBookingEmail(result.booking, 'confirmed');
    res.json({ booking: mapBookingRowToApi(result.booking), message: 'Payment successful' });
  } catch (error) {
    console.error('Error verifying payment:', error);
    res.status(500).json({ message: 'Payment verification failed' });
  }
});

export default router;
