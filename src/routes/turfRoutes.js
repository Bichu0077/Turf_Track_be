import express from 'express';
import { supabaseAdmin } from '../config/database.js';
import { asyncHandler } from '../middleware/asyncHandler.js';
import { auth } from '../middleware/auth.js';
import { mapTurfRowToApi } from '../mappers/turfMapper.js';
import { TENTATIVE_MINUTES } from '../services/bookingService.js';
import { getImageProblem } from '../utils/imageUtils.js';
import { calculateDistance } from '../utils/locationUtils.js';
import { endTimeToMinutes, timeToMinutes, todayAtTurf } from '../utils/timeUtils.js';

const router = express.Router();
const MAX_IMAGE_MB = 5;
const INVALID_ID = '22P02';

async function findTurf(id) {
  const { data, error } = await supabaseAdmin.from('turfs').select('*').eq('id', id).maybeSingle();
  if (error && error.code !== INVALID_ID) throw error;
  return data || null;
}

/**
 * Validate a turf form. Returns { error } or { fields } ready for the database.
 * Fields that were not sent are left out, so an update keeps their old values.
 */
function parseTurf(body, existing = null) {
  const { name, location, description, images, pricePerHour, operatingHours, amenities } = body || {};
  if (typeof name !== 'string' || !name.trim() || !location || !pricePerHour) {
    return { error: 'Name, location, and price per hour are required' };
  }
  const price = Number(pricePerHour);
  if (!Number.isFinite(price) || price <= 0) return { error: 'Price per hour must be more than 0' };

  const time = /^([01]\d|2[0-3]):[0-5]\d$/;
  const { open, close } = operatingHours || {};
  if (!time.test(open) || !time.test(close)) return { error: 'Operating hours (open and close) are required' };
  if (open === close && open !== '00:00') return { error: 'Opening and closing times must be different' };

  const address = typeof location === 'string' ? location.trim() : String(location.address || '').trim();
  if (!address) return { error: 'Invalid location format' };

  let coordinates = null;
  if (typeof location === 'object') {
    const latitude = parseFloat(location.latitude);
    const longitude = parseFloat(location.longitude);
    if (Math.abs(latitude) <= 90 && Math.abs(longitude) <= 180) coordinates = { address, latitude, longitude };
  }
  // The address alone was sent back unchanged, so the saved map position still applies
  const saved = existing?.location_coordinates;
  if (!coordinates && saved?.address === address) coordinates = saved;

  const fields = {
    name: name.trim(),
    location: address,
    location_coordinates: coordinates,
    price_per_hour: price,
    operating_hours: { open, close },
  };
  if (description !== undefined) fields.description = String(description || '');
  if (amenities !== undefined) {
    if (!Array.isArray(amenities)) return { error: 'Invalid amenities' };
    fields.amenities = amenities.map((a) => String(a).trim()).filter(Boolean);
  }
  if (images !== undefined) {
    if (!Array.isArray(images)) return { error: 'Invalid images' };
    fields.images = images.filter(Boolean);
    const problem = fields.images.map((image) => getImageProblem(image, MAX_IMAGE_MB)).find(Boolean);
    if (problem) return { error: problem };
  }
  return { fields };
}

// Get all public turfs, optionally only those within a radius (km) of a point
router.get('/public', asyncHandler(async (req, res) => {
  const { data, error } = await supabaseAdmin.from('turfs').select('*').order('created_at', { ascending: false });
  if (error) throw error;

  // Images are stored inline, so the list only carries the cover image
  let turfs = data.map((row) => {
    const turf = mapTurfRowToApi(row);
    return { ...turf, images: turf.images.slice(0, 1) };
  });

  const [lat, lon, radius] = [req.query.lat, req.query.lon, req.query.radius].map(parseFloat);
  if ([lat, lon, radius].every(Number.isFinite)) {
    turfs = turfs.filter(({ locationCoordinates: { latitude, longitude } }) =>
      latitude !== null && longitude !== null && calculateDistance(lat, lon, latitude, longitude) <= radius);
  }
  res.json({ turfs });
}));

// Get turfs owned by current user
router.get('/mine', auth('admin'), asyncHandler(async (req, res) => {
  const { data, error } = await supabaseAdmin
    .from('turfs')
    .select('*')
    .eq('owner', req.user.sub)
    .order('created_at', { ascending: false });
  if (error) throw error;
  res.json({ turfs: data.map(mapTurfRowToApi) });
}));

// Get single turf by ID
router.get('/:id', asyncHandler(async (req, res) => {
  const turf = await findTurf(req.params.id);
  if (!turf) return res.status(404).json({ message: 'Turf not found' });
  res.json({ turf: mapTurfRowToApi(turf) });
}));

// Get the hours that are already booked on a date
router.get('/:id/availability', asyncHandler(async (req, res) => {
  const { date } = req.query;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || Number.isNaN(Date.parse(date))) {
    return res.status(400).json({ message: 'date (YYYY-MM-DD) is required' });
  }

  const { data, error } = await supabaseAdmin
    .from('bookings')
    .select('start_time, end_time, booking_status, created_at')
    .eq('turf_id', req.params.id)
    .eq('booking_date', date)
    .neq('booking_status', 'cancelled');
  if (error?.code === INVALID_ID) return res.status(404).json({ message: 'Turf not found' });
  if (error) throw error;

  const cutoff = Date.now() - TENTATIVE_MINUTES * 60 * 1000;
  const bookedTimes = new Set();
  data
    .filter((b) => b.booking_status !== 'tentative' || Date.parse(b.created_at) >= cutoff)
    .forEach((b) => {
      const firstHour = Math.floor(timeToMinutes(b.start_time) / 60);
      for (let hour = firstHour; hour * 60 < endTimeToMinutes(b.end_time); hour += 1) {
        bookedTimes.add(`${String(hour).padStart(2, '0')}:00`);
      }
    });
  res.json({ bookedTimes: [...bookedTimes] });
}));

// Create turf
router.post('/', auth('admin'), asyncHandler(async (req, res) => {
  const { error: invalid, fields } = parseTurf(req.body);
  if (invalid) return res.status(400).json({ message: invalid });

  const { data, error } = await supabaseAdmin
    .from('turfs')
    .insert({ ...fields, owner: req.user.sub })
    .select()
    .single();
  if (error) throw error;
  res.status(201).json({ turf: mapTurfRowToApi(data) });
}));

// Update turf
router.put('/:id', auth('admin'), asyncHandler(async (req, res) => {
  const existing = await findTurf(req.params.id);
  if (!existing) return res.status(404).json({ message: 'Turf not found' });
  if (existing.owner !== req.user.sub) {
    return res.status(403).json({ message: 'Not authorized to update this turf' });
  }

  const { error: invalid, fields } = parseTurf(req.body, existing);
  if (invalid) return res.status(400).json({ message: invalid });

  const { data, error } = await supabaseAdmin
    .from('turfs')
    .update(fields)
    .eq('id', existing.id)
    .select()
    .single();
  if (error) throw error;
  res.json({ turf: mapTurfRowToApi(data) });
}));

// Delete turf. Its bookings are deleted with it, so customers who have paid or
// are due to play, and money still owed to the owner, have to be settled first.
router.delete('/:id', auth('admin'), asyncHandler(async (req, res) => {
  const turf = await findTurf(req.params.id);
  if (!turf) return res.status(404).json({ message: 'Turf not found' });
  if (turf.owner !== req.user.sub) {
    return res.status(403).json({ message: 'Not authorized to delete this turf' });
  }

  const confirmed = () => supabaseAdmin
    .from('bookings').select('id').eq('turf_id', turf.id).eq('booking_status', 'confirmed').limit(1);
  const [upcoming, unsettled, refunds] = await Promise.all([
    confirmed().gte('booking_date', todayAtTurf()),
    confirmed().eq('payment_method', 'online').eq('owner_settlement_status', 'pending'),
    supabaseAdmin.from('bookings').select('id').eq('turf_id', turf.id).eq('booking_status', 'cancelled')
      .eq('payment_status', 'completed').gt('refund_amount', 0).limit(1),
  ]);
  const failed = upcoming.error || unsettled.error || refunds.error;
  if (failed) throw failed;
  if (upcoming.data.length) {
    return res.status(409).json({ message: 'This turf has upcoming bookings, so it cannot be deleted yet' });
  }
  if (unsettled.data.length) {
    return res.status(409).json({ message: 'This turf has payments that have not been paid out to you yet' });
  }

  if (refunds.data.length) {
    return res.status(409).json({ message: 'This turf has cancelled bookings that are still waiting for a refund' });
  }

  const { error } = await supabaseAdmin.from('turfs').delete().eq('id', turf.id);
  if (error) throw error;
  res.json({ message: 'Turf deleted successfully' });
}));

export default router;
