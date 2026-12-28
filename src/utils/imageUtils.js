const MB = 1024 * 1024;

/**
 * Check an image sent by a client: a web link, or an uploaded image within the
 * size limit. Returns an error message, or null.
 */
export function getImageProblem(image, maxMb) {
  if (typeof image !== 'string') return 'Invalid image';
  if (/^https?:\/\//.test(image) || /^\/[^/]/.test(image)) return null;
  if (!/^data:image\/(png|jpe?g|webp|gif);base64,/.test(image)) return 'Images must be PNG, JPG, WebP or GIF';
  const sizeInMb = ((image.length - image.indexOf(',') - 1) * 3) / 4 / MB;
  return sizeInMb > maxMb
    ? `Image size (${sizeInMb.toFixed(1)}MB) is too large. Please compress the image or choose a smaller one.`
    : null;
}
