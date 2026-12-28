import express from 'express';
import { fetchAll, supabaseAdmin } from '../config/database.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { auth } from '../middleware/auth.js';
import { isRefundPending, mapBookingRowToApi } from '../mappers/bookingMapper.js';
import { mapTurfRowToApi } from '../mappers/turfMapper.js';
import { getUserActivities } from '../utils/activityLogger.js';
import { formatDate } from '../utils/dateFormatter.js';
import { buildSearchFilter, getPagination } from '../utils/searchUtils.js';
import { dateAtTurf, todayAtTurf } from '../utils/timeUtils.js';

const router = express.Router();
router.use(auth('superadmin'));

const BOOKING_SEARCH_COLUMNS = ['user_name', 'user_email', 'turf_name'];

/**
 * Run a list query for the requested page, with an optional text search
 */
async function getPage(req, query, searchColumns) {
  const { page, limit, from, to } = getPagination(req.query);
  const search = buildSearchFilter(req.query.search, searchColumns);
  if (search) query = query.or(search);

  const { data, error, count } = await query.order('created_at', { ascending: false }).order('id').range(from, to);
  // PGRST103: the page is past the end of the list
  if (error && error.code !== 'PGRST103') throw error;
  const total = count || 0;
  return { rows: data || [], pagination: { page, limit, total, totalPages: Math.ceil(total / limit) } };
}

// Dashboard Overview
router.get('/overview', asyncHandler(async (req, res) => {
  const countRows = async (query) => {
    const { count, error } = await query;
    if (error) throw error;
    return count;
  };
  const profiles = () => supabaseAdmin.from('profiles').select('id', { count: 'exact', head: true });

  const [bookings, activeTurfs, turfOwners, regularUsers] = await Promise.all([
    fetchAll(() => supabaseAdmin
      .from('bookings').select('id, total_amount, payment_status, booking_status, refund_amount, created_at').order('created_at').order('id')),
    countRows(supabaseAdmin.from('turfs').select('id', { count: 'exact', head: true })),
    countRows(profiles().eq('role', 'admin')),
    countRows(profiles().eq('role', 'user')),
  ]);

  const today = todayAtTurf();
  const isToday = (b) => dateAtTurf(b.created_at) === today;
  const revenue = (list) => list
    .filter((b) => b.payment_status === 'completed' && !isRefundPending(b))
    .reduce((sum, b) => sum + Number(b.total_amount), 0)
    .toFixed(2);

  const createdToday = bookings.filter(isToday);
  const totalUsers = turfOwners + regularUsers;
  const todayRevenue = revenue(createdToday);
  res.json({
    stats: {
      totalBookings: bookings.length,
      todayBookings: createdToday.length,
      totalRevenue: revenue(bookings),
      todayRevenue,
      activeTurfs,
      totalUsers,
      turfOwners,
      regularUsers,
    },
    recentActivity: [
      `${createdToday.length} bookings created today`,
      `₹${todayRevenue} revenue generated today`,
      `${activeTurfs} active turfs on platform`,
      `${totalUsers} total users registered`,
    ],
  });
}));

// Get All Bookings
router.get('/bookings', asyncHandler(async (req, res) => {
  const { status, date } = req.query;
  let query = supabaseAdmin.from('bookings').select('*', { count: 'exact' });
  if (status) query = query.eq('booking_status', status);
  if (date) query = query.eq('booking_date', date);

  const { rows, pagination } = await getPage(req, query, BOOKING_SEARCH_COLUMNS);
  res.json({ bookings: rows.map(mapBookingRowToApi), pagination });
}));

// Get All Payments
router.get('/payments', asyncHandler(async (req, res) => {
  const { method, status } = req.query;
  let query = supabaseAdmin
    .from('bookings').select('*', { count: 'exact' }).neq('payment_status', 'pending').gt('total_amount', 0);
  if (method) query = query.eq('payment_method', method);
  if (status) query = query.eq('payment_status', status);

  const { rows, pagination } = await getPage(req, query, BOOKING_SEARCH_COLUMNS);
  const payments = rows.map((b) => ({
    id: b.id,
    bookingId: b.id,
    userId: b.user_id,
    userName: b.user_name,
    userEmail: b.user_email,
    turfName: b.turf_name,
    amount: Number(b.total_amount),
    paymentMethod: b.payment_method,
    paymentStatus: b.payment_status,
    razorpayOrderId: b.razorpay_order_id,
    razorpayPaymentId: b.razorpay_payment_id,
    bookingDate: b.booking_date,
    createdAt: b.created_at,
  }));
  res.json({ payments, pagination });
}));

// Get All Turfs
router.get('/turfs', asyncHandler(async (req, res) => {
  const query = supabaseAdmin.from('turfs').select('*', { count: 'exact' });
  const { rows, pagination } = await getPage(req, query, ['name', 'location']);

  const { data: owners, error } = await supabaseAdmin
    .from('profiles').select('id, name, email').in('id', [...new Set(rows.map((t) => t.owner))]);
  if (error) throw error;

  const turfs = rows.map((turf) => {
    const owner = owners.find((o) => o.id === turf.owner);
    return {
      ...mapTurfRowToApi(turf),
      ownerId: turf.owner,
      ownerName: owner?.name || 'Unknown Owner',
      ownerEmail: owner?.email || '',
    };
  });
  res.json({ turfs, pagination });
}));

// Get All Users
router.get('/users', asyncHandler(async (req, res) => {
  const { role } = req.query;
  let query = supabaseAdmin.from('profiles').select('*', { count: 'exact' }).neq('role', 'superadmin');
  if (role && role !== 'all') query = query.eq('role', role);

  const { rows, pagination } = await getPage(req, query, ['name', 'phone', 'email']);
  const users = await Promise.all(rows.map(async (profile) => {
    const { data } = await supabaseAdmin.auth.admin.getUserById(profile.id);
    return {
      id: profile.id,
      name: profile.name || '',
      email: data?.user?.email || profile.email || '',
      phone: profile.phone || '',
      role: profile.role,
      location: profile.location || '',
      company: profile.company || '',
      createdAt: formatDate(data?.user?.created_at || profile.created_at),
      lastSignIn: formatDate(data?.user?.last_sign_in_at) || 'N/A',
      avatar: profile.profile_pic,
    };
  }));
  res.json({ users, pagination });
}));

// Activity Logs
router.get('/activity-logs', asyncHandler(async (req, res) => {
  res.json({ activities: await getUserActivities(req.user.id, req.query.limit || 100) });
}));

export default router;
