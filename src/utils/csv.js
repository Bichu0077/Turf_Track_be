/**
 * Convert rows to CSV. Text that a spreadsheet would run as a formula is
 * prefixed with an apostrophe so it stays text.
 */
export function toCsv(rows) {
  const headers = Object.keys(rows[0]);
  const cell = (value) => {
    if (value === null || value === undefined) return '';
    if (typeof value !== 'string') return String(value);
    const text = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  return [headers.join(','), ...rows.map((row) => headers.map((h) => cell(row[h])).join(','))].join('\n');
}
