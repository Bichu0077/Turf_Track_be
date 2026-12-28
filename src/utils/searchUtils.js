/**
 * Build an "any of these columns contains the text" filter.
 * Characters with a meaning in PostgREST filters are removed so a search
 * cannot change the query. Returns null if nothing is left to search for.
 */
export function buildSearchFilter(search, columns) {
  const term = String(search || '').replace(/[,()"\\%*:]/g, ' ').trim();
  return term ? columns.map((column) => `${column}.ilike.%${term}%`).join(',') : null;
}

/**
 * Read page and limit from a query string, keeping them within safe bounds
 */
export function getPagination({ page, limit }) {
  const safePage = Math.max(1, Math.floor(Number(page)) || 1);
  const safeLimit = Math.min(100, Math.max(1, Math.floor(Number(limit)) || 50));
  const from = (safePage - 1) * safeLimit;
  return { page: safePage, limit: safeLimit, from, to: from + safeLimit - 1 };
}
