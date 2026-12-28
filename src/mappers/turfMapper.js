import { formatDate } from '../utils/dateFormatter.js';

/**
 * Map turf database row to API response
 */
export function mapTurfRowToApi(row) {
  const coordinates = row.location_coordinates;
  const address = coordinates?.address || row.location || 'Location not available';

  return {
    _id: row.id,
    id: row.id,
    owner: row.owner,
    name: row.name,
    location: address,
    locationCoordinates: {
      address,
      latitude: coordinates?.latitude ?? null,
      longitude: coordinates?.longitude ?? null,
    },
    description: row.description || '',
    images: Array.isArray(row.images) ? row.images : [],
    pricePerHour: Number(row.price_per_hour) || 0,
    operatingHours: row.operating_hours || { open: '06:00', close: '22:00' },
    amenities: Array.isArray(row.amenities) ? row.amenities : [],
    createdAt: formatDate(row.created_at),
    updatedAt: formatDate(row.updated_at),
  };
}
