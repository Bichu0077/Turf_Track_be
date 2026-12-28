import nodemailer from 'nodemailer';
import { OTP_EXPIRY_SECONDS } from '../config/constants.js';
import { isRefundPending } from '../mappers/bookingMapper.js';

const SEND_TIMEOUT_MS = 10000;
const SUBJECTS = {
  confirmed: 'Your booking is confirmed',
  cancelled: 'Your booking is cancelled',
  refunded: 'Your refund has been sent',
};

function getMailFrom() {
  return process.env.MAIL_FROM || process.env.SMTP_USER || 'Turf Track <onboarding@resend.dev>';
}

async function sendWithResend(message) {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ from: process.env.RESEND_FROM || getMailFrom(), ...message, to: [message.to] }),
    signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
  });
  if (!response.ok) {
    const details = await response.text().catch(() => '');
    throw new Error(`Resend API error ${response.status}: ${details}`);
  }
}

async function sendWithSmtp(message) {
  const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE).toLowerCase() === 'true',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
    connectionTimeout: SEND_TIMEOUT_MS,
    greetingTimeout: SEND_TIMEOUT_MS,
    socketTimeout: SEND_TIMEOUT_MS,
  });
  try {
    // Gmail only sends as the signed-in account, so that address is always the sender
    await transporter.sendMail({
      from: process.env.SMTP_USER, ...message, to: { name: '', address: message.to },
    });
  } catch (err) {
    if (err?.code === 'EAUTH') {
      throw new Error('SMTP sign-in failed. For Gmail, set SMTP_PASS to a valid App Password.', { cause: err });
    }
    throw err;
  } finally {
    transporter.close();
  }
}

/**
 * Send an email with the configured provider
 */
export async function sendEmail(message) {
  const provider = String(process.env.EMAIL_PROVIDER || '').trim().toLowerCase();
  const hasResend = Boolean(process.env.RESEND_API_KEY);
  const hasSmtp = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);

  if (hasResend && (provider === 'resend' || !hasSmtp)) {
    try {
      return await sendWithResend(message);
    } catch (err) {
      if (!hasSmtp) throw err;
      console.warn('Resend failed; falling back to SMTP.', err.message);
    }
  }
  if (hasSmtp) return sendWithSmtp(message);
  throw new Error('No email provider configured. Set SMTP_* or RESEND_API_KEY.');
}

/**
 * Send OTP email to user
 */
export async function sendOtpEmail(toEmail, code) {
  const expires = `It expires in ${Math.floor(OTP_EXPIRY_SECONDS / 60)} minutes.`;
  await sendEmail({
    to: toEmail,
    subject: 'Your verification code',
    text: `Your OTP code: ${code}\n\n${expires}`,
    html: `<p>Your OTP code: <strong>${code}</strong></p><p>${expires}</p>`,
  });
}

/**
 * Tell a user, at their old address, that their account email was changed
 */
export async function sendEmailChangedNotice(oldEmail) {
  try {
    await sendEmail({
      to: oldEmail,
      subject: 'Your account email was changed',
      text: 'The email address of your TurfTrack account was just changed. If this was not you, please contact support.',
    });
  } catch (err) {
    console.error('Could not send the email change notice:', err.message);
  }
}

/**
 * Tell a customer about their booking. The booking has already been saved, so
 * a failed email is logged and never reported as a failed booking.
 */
export async function sendBookingEmail(booking, event) {
  const time = (t) => String(t).slice(0, 5);
  const lines = [
    `Turf: ${booking.turf_name}`,
    `Date: ${booking.booking_date}`,
    `Time: ${time(booking.start_time)} - ${time(booking.end_time)}`,
    `Amount: Rs. ${Number(booking.total_amount)}`,
    `Booking ID: ${booking.id}`,
  ];
  if (event === 'cancelled' || event === 'refunded') {
    const refund = Number(booking.refund_amount || 0);
    if (!refund) lines.push('No refund is due for this booking.');
    else if (isRefundPending(booking)) lines.push(`Refund pending: Rs. ${refund}. We will email you when it has been sent.`);
    else lines.push(`Refund: Rs. ${refund}. It goes back to the way you paid, usually within 5 to 7 working days.`);
  } else {
    lines.push(booking.payment_status === 'completed' ? 'Payment received.' : 'Please pay at the turf.');
  }
  try {
    await sendEmail({
      to: booking.user_email,
      subject: SUBJECTS[event],
      text: lines.join('\n'),
    });
  } catch (err) {
    console.error(`Could not send the ${event} email for booking ${booking.id}:`, err.message);
  }
}
