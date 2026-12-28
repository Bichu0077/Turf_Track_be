import crypto from 'crypto';

/**
 * Generate a 6-digit OTP code
 */
export function generateOtpCode() {
  return String(crypto.randomInt(1000000)).padStart(6, '0');
}
