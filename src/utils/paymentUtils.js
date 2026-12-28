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
  
  const body = orderId + "|" + paymentId;
  const expectedSignature = crypto
    .createHmac("sha256", razorpayKeySecret)
    .update(body.toString())
    .digest("hex");
  
  return expectedSignature === signature;
}
