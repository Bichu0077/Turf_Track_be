import { canCancelBooking } from '../utils/timeUtils.js';

/**
 * Whether a cancelled booking's money has still to be sent back
 */
export const isRefundPending = (row) =>
  row.booking_status === 'cancelled' && row.payment_status === 'completed' && Number(row.refund_amount) > 0;

/**
 * Map booking database row to API response
 */
export function mapBookingRowToApi(row) {
  return {
    id: row.id,
    turfId: row.turf_id,
    turfName: row.turf_name,
    userName: row.user_name,
    userEmail: row.user_email,
    userPhone: row.user_phone,
    bookingDate: row.booking_date,
    startTime: String(row.start_time).slice(0, 5),
    endTime: String(row.end_time).slice(0, 5),
    totalAmount: Number(row.total_amount || 0),
    paymentStatus: row.payment_status || 'pending',
    paymentMethod: row.payment_method || null,
    bookingStatus: row.booking_status || 'confirmed',
    razorpayOrderId: row.razorpay_order_id || null,
    razorpayPaymentId: row.razorpay_payment_id || null,
    cancelledAt: row.cancelled_at || null,
    cancellationReason: row.cancellation_reason || null,
    refundAmount: row.refund_amount === null || row.refund_amount === undefined ? undefined : Number(row.refund_amount),
    refundPending: isRefundPending(row),
    bookingType: row.booking_type || 'customer',
    notes: row.notes || null,
    canCancel: row.booking_status === 'confirmed' ? canCancelBooking(row.booking_date, row.start_time) : false,
    createdAt: row.created_at,
    // Owner settlement information
    ownerSettlementStatus: row.owner_settlement_status || 'pending',
    payoutAmount: row.payout_amount ? Number(row.payout_amount) : null,
    settledAt: row.settled_at || null,
  };
}
