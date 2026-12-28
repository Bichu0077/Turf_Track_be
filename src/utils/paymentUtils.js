import crypto from 'crypto';
import { razorpayKeySecret } from '../config/razorpay.js';

/**
 * Calculate a booking's total from the turf's hourly rate.
 * Returns null if the turf has no valid price.
 */
export function calculateBookingTotal(pricePerHour, startMinutes, endMinutes) {
  const rate = Number(pricePerHour);
  if (!Number.isFinite(rate) || rate <= 0) return null;
  return rate * ((endMinutes - startMinutes) / 60);
}

/**
 * Verify Razorpay signature
 */
export function verifyRazorpaySignature(orderId, paymentId, signature) {
  if (!razorpayKeySecret) return false;
  const expected = crypto.createHmac('sha256', razorpayKeySecret).update(`${orderId}|${paymentId}`).digest();
  const received = Buffer.from(String(signature), 'hex');
  return received.length === expected.length && crypto.timingSafeEqual(received, expected);
}
