import express from 'express';
import { fetchAll, supabaseAdmin } from '../config/database.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { razorpay } from '../config/razorpay.js';
import { auth } from '../middleware/auth.js';
import { sendBookingEmail } from '../services/emailService.js';
import { refundBooking } from '../services/paymentService.js';
import { appendUserActivity } from '../utils/activityLogger.js';
import { canCancelBooking } from '../utils/timeUtils.js';

const router = express.Router();

/**
 * Online bookings whose money is owed to turf owners. A booking counts once it
 * is too late for a refund, so owners are never paid money that goes back.
 */
async function getOwedBookings() {
  const bookings = await fetchAll(() => supabaseAdmin
    .from('bookings')
    .select('*, turfs(owner)')
    .eq('payment_method', 'online')
    .eq('payment_status', 'completed')
    .eq('booking_status', 'confirmed')
    .eq('owner_settlement_status', 'pending')
    .order('created_at', { ascending: false })
    .order('id'));
  return bookings.filter((b) => !canCancelBooking(b.booking_date, b.start_time));
}

const owedAmount = (b) => Number(b.payout_amount ?? b.total_amount);

// Money owed to each turf owner
router.get('/pending-transfers', auth('superadmin'), asyncHandler(async (req, res) => {
  const owed = await getOwedBookings();
  const ownerIds = [...new Set(owed.map((b) => b.turfs.owner))];
  const { data: owners, error } = await supabaseAdmin.from('profiles').select('id, name, email').in('id', ownerIds);
  if (error) throw error;

  const transfers = ownerIds.map((ownerId) => {
    const owner = owners.find((o) => o.id === ownerId);
    const bookings = owed.filter((b) => b.turfs.owner === ownerId);
    const total = bookings.reduce((sum, b) => sum + owedAmount(b), 0);
    return {
      turfOwnerId: ownerId,
      turfOwnerName: owner?.name || 'Unknown Owner',
      turfOwnerEmail: owner?.email || '',
      totalEarnings: total,
      netAmount: total,
      bookings: bookings.map((b) => ({
        id: b.id,
        userName: b.user_name,
        userEmail: b.user_email,
        turfName: b.turf_name,
        amount: owedAmount(b),
        bookingDate: b.booking_date,
        startTime: b.start_time,
        endTime: b.end_time,
        createdAt: b.created_at,
      })),
    };
  });
  res.json({ transfers });
}));

// Record that an owner has been paid for the bookings the super admin was shown
router.post('/mark-owner-paid', auth('superadmin'), asyncHandler(async (req, res) => {
  const { ownerId, bookingIds } = req.body || {};
  if (!ownerId || !Array.isArray(bookingIds) || bookingIds.length === 0) {
    return res.status(400).json({ message: 'Owner ID and booking IDs are required' });
  }

  const due = (await getOwedBookings()).filter((b) => b.turfs.owner === ownerId && bookingIds.includes(b.id));
  if (due.length !== new Set(bookingIds).size) {
    return res.status(409).json({ message: 'These payments have changed. Please refresh and try again.' });
  }

  const { data: settled, error } = await supabaseAdmin
    .from('bookings')
    .update({ owner_settlement_status: 'completed', settled_at: new Date().toISOString() })
    .in('id', due.map((b) => b.id))
    .eq('owner_settlement_status', 'pending')
    .select('id, total_amount, payout_amount');
  if (error) throw error;

  const actualAmount = settled.reduce((sum, b) => sum + owedAmount(b), 0);
  await appendUserActivity(req.user.id, {
    type: 'superadmin_mark_owner_paid',
    message: `Marked an owner as paid ₹${actualAmount} for ${settled.length} online bookings`,
    details: { ownerId, actualAmount, bookingIds: settled.map((b) => b.id) },
  });
  res.json({
    message: `Owner marked as paid for ${settled.length} online bookings.`,
    ownerId,
    actualAmount,
    bookingsCount: settled.length,
  });
}));

// Cancelled bookings whose refund Razorpay has not accepted yet
const pendingRefunds = () => supabaseAdmin
  .from('bookings')
  .select('*')
  .eq('booking_status', 'cancelled')
  .eq('payment_status', 'completed')
  .gt('refund_amount', 0);

router.get('/pending-refunds', auth('superadmin'), asyncHandler(async (req, res) => {
  const bookings = await fetchAll(() => pendingRefunds().order('cancelled_at').order('id'));
  res.json({
    refunds: bookings.map((b) => ({
      bookingId: b.id,
      userName: b.user_name,
      userEmail: b.user_email,
      turfName: b.turf_name,
      amount: Number(b.refund_amount),
      cancelledAt: b.cancelled_at,
      razorpayPaymentId: b.razorpay_payment_id,
    })),
  });
}));

router.post('/pending-refunds/:id/retry', auth('superadmin'), asyncHandler(async (req, res) => {
  if (!razorpay) return res.status(503).json({ message: 'Payment service is not configured' });
  const { data: booking, error } = await pendingRefunds().eq('id', req.params.id).maybeSingle();
  if (error) throw error;
  if (!booking) return res.status(409).json({ message: 'This refund is no longer pending. Please refresh.' });

  let refunded;
  try {
    refunded = await refundBooking(booking);
  } catch (err) {
    console.error(`Refund still pending for booking ${booking.id}:`, err);
    return res.status(502).json({ message: err.message });
  }
  await sendBookingEmail(refunded, 'refunded');
  await appendUserActivity(req.user.id, {
    type: 'superadmin_retry_refund',
    message: `Refunded ₹${Number(booking.refund_amount)} for a cancelled booking`,
    details: { bookingId: booking.id },
  });
  res.json({ message: 'Refund sent' });
}));

export default router;
