import { ipKeyGenerator, rateLimit } from 'express-rate-limit';
import { normalizeEmail } from '../services/authService.js';

const WINDOW_MS = 15 * 60 * 1000;

const limiter = (limit, message, options = {}) => rateLimit({
  windowMs: WINDOW_MS,
  limit,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message },
  ...options,
});

const ip = (req) => ipKeyGenerator(req.ip);

// Many users can share one address behind a proxy, so this only stops floods.
// The limits below count by account instead.
export const authFloodLimit = limiter(300, 'Too many requests. Please try again later.');

// Failed sign-ins only
export const loginLimit = limiter(10, 'Too many failed sign-ins. Please try again in 15 minutes.', {
  skipSuccessfulRequests: true,
  keyGenerator: (req) => `${ip(req)}:${normalizeEmail(req.body?.email)}`,
});

// Bookings and cancellations by one user, each of which sends an email.
// Codes sent by email are limited in the database, in verificationStore.js.
export const bookingLimit = limiter(30, 'Too many bookings. Please try again in 15 minutes.', {
  keyGenerator: (req) => req.user.id,
});
