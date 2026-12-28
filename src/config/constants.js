export const OTP_EXPIRY_SECONDS = Number(process.env.OTP_EXPIRY_SECONDS || 600); // 10 minutes default
export const isProduction = process.env.NODE_ENV === 'production';
export const PORT = process.env.PORT || 3000;
export const MIN_PASSWORD_LENGTH = 6;
