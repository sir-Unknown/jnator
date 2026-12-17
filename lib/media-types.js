/**
 * Media Types
 *
 * What a request or response body is, for the API description. Only JSON bodies get a schema; any other
 * body is described by its media type alone, so a login page or a download is not left blank.
 */

export const JSON_MEDIA = "application/json";
export const FORM_MEDIA = "application/x-www-form-urlencoded";

/** "text/html; charset=utf-8" → "text/html". */
export function baseMediaType(value) {
  return (value || "").split(";")[0].trim().toLowerCase();
}

export const isJsonMedia = (mediaType) => /(?:^|[/+])json$/.test(mediaType);

/**
 * The media type of a response body worth describing: not JSON (that has a schema), not empty and not
 * a redirect page, whose body is boilerplate.
 * @returns {string|null}
 */
export function describedResponseMedia(rawType, status) {
  const mediaType = baseMediaType(rawType);
  if (!mediaType || mediaType === "x-unknown" || isJsonMedia(mediaType)) return null;
  if (status >= 300 && status < 400) return null;
  return mediaType;
}

/** Text is a string; anything else (images, PDFs, downloads) is binary. */
export function plainMediaSchema(mediaType) {
  return /^text\/|[/+]xml$|javascript/.test(mediaType)
    ? { type: "string" }
    : { type: "string", format: "binary" };
}
