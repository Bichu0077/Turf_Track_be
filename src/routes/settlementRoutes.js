import express from 'express';
import { fetchAll, supabaseAdmin } from '../config/database.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { auth } from '../middleware/auth.js';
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

export default router;
