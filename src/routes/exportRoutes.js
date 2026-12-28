import express from 'express';
import { fetchAll, supabaseAdmin } from '../config/database.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { auth } from '../middleware/auth.js';
import { appendUserActivity } from '../utils/activityLogger.js';
import { toCsv } from '../utils/csv.js';
import { todayAtTurf } from '../utils/timeUtils.js';

const router = express.Router();

const newestFirst = (query) => query.order('created_at', { ascending: false }).order('id');
const allProfiles = () => fetchAll(() => newestFirst(supabaseAdmin.from('profiles').select('*')));

const exporters = {
  async bookings() {
    const rows = await fetchAll(() => newestFirst(supabaseAdmin.from('bookings').select('*')));
    return rows.map((b) => ({
      'Booking ID': b.id,
      'Turf Name': b.turf_name,
      'User Name': b.user_name,
      'User Email': b.user_email,
      'User Phone': b.user_phone,
      'Booking Date': b.booking_date,
      'Start Time': b.start_time,
      'End Time': b.end_time,
      'Total Amount': b.total_amount,
      'Payment Status': b.payment_status,
      'Payment Method': b.payment_method,
      'Booking Status': b.booking_status,
      'Refund Amount': b.refund_amount,
      'Created At': b.created_at,
    }));
  },

  async payments() {
    const rows = await fetchAll(() => newestFirst(
      supabaseAdmin.from('bookings').select('*').neq('payment_status', 'pending').gt('total_amount', 0)));
    return rows.map((p) => ({
      'Booking ID': p.id,
      'User Name': p.user_name,
      'User Email': p.user_email,
      'Turf Name': p.turf_name,
      'Amount': p.total_amount,
      'Payment Method': p.payment_method,
      'Payment Status': p.payment_status,
      'Refund Amount': p.refund_amount,
      'Razorpay Order ID': p.razorpay_order_id,
      'Razorpay Payment ID': p.razorpay_payment_id,
      'Created At': p.created_at,
    }));
  },

  async turfs() {
    const [rows, profiles] = await Promise.all([
      fetchAll(() => newestFirst(supabaseAdmin
        .from('turfs').select('id, name, location, price_per_hour, amenities, owner, created_at'))),
      allProfiles(),
    ]);
    const owners = new Map(profiles.map((p) => [p.id, p]));
    return rows.map((t) => ({
      'Turf ID': t.id,
      'Turf Name': t.name,
      'Location': t.location,
      'Price Per Hour': t.price_per_hour,
      'Owner Name': owners.get(t.owner)?.name || 'Unknown',
      'Owner Email': owners.get(t.owner)?.email || '',
      'Amenities': Array.isArray(t.amenities) ? t.amenities.join(', ') : '',
      'Created At': t.created_at,
    }));
  },

  async users() {
    const profiles = await allProfiles();
    return profiles.filter((p) => p.role !== 'superadmin').map((p) => ({
      'User ID': p.id,
      'Name': p.name,
      'Email': p.email,
      'Phone': p.phone,
      'Role': p.role,
      'Location': p.location,
      'Company': p.company,
      'Created At': p.created_at,
    }));
  },
};

// Export Data
router.get('/:type', auth('superadmin'), asyncHandler(async (req, res) => {
  const { type } = req.params;
  if (!Object.hasOwn(exporters, type)) return res.status(400).json({ message: 'Invalid export type' });

  const rows = await exporters[type]();
  if (rows.length === 0) return res.status(404).json({ message: 'No data to export' });

  await appendUserActivity(req.user.id, {
    type: 'superadmin_export_data',
    message: `Exported ${type} data`,
    details: { type, rows: rows.length },
  });
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${type}_${todayAtTurf()}.csv"`);
  res.send(toCsv(rows));
}));

export default router;
