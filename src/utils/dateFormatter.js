/**
 * Convert a date to ISO format, or null if it is missing or invalid
 */
export function formatDate(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}
