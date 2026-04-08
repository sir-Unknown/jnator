/**
 * Security Filters
 * 
 * Ensures no sensitive data leaks into the generated OpenAPI spec.
 * Detects authentication patterns and marks endpoints accordingly.
 */

// ─── URL Filters ─────────────────────────────────────────────────

/** Content types that represent API-like traffic */
const API_CONTENT_TYPES = [
  "application/json",
  "application/xml",
  "text/xml",
  "application/x-www-form-urlencoded",
  "multipart/form-data",
  "application/graphql",
  "application/grpc",
  "application/protobuf"
];

/** URL patterns to exclude (noise, tracking, static assets) */
const EXCLUDED_PATTERNS = [
  // Analytics & tracking
  /google-analytics\.com/i,
  /googletagmanager\.com/i,
  /facebook\.com\/tr/i,
  /hotjar\.com/i,
  /segment\.(com|io)/i,
  /mixpanel\.com/i,
  /amplitude\.com/i,
  /sentry\.io/i,
  /newrelic\.com/i,
  /datadog/i,

  // Static assets
  /\.(js|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map)(\?|$)/i,

  // Browser internals
  /^chrome-extension:\/\//,
  /^moz-extension:\/\//,
  /^about:/,
  /^data:/,
  /^blob:/,

  // CDNs
  /cdnjs\.cloudflare\.com/i,
  /unpkg\.com/i,
  /jsdelivr\.net/i,

  // WebSocket upgrade (no REST payload)
  /^wss?:\/\//i
];

/**
 * Determine if a request should be captured.
 * 
 * @param {object} entry - HAR entry from DevTools Network
 * @returns {boolean}
 */
export function shouldCapture(entry) {
  const url = entry.request?.url || "";

  // Must be HTTP(S)
  if (!url.startsWith("http")) return false;

  // Check exclusion patterns
  for (const pattern of EXCLUDED_PATTERNS) {
    if (pattern.test(url)) return false;
  }

  // Prefer API-like content types when response is available
  const responseType = getContentType(entry.response?.headers);
  if (responseType) {
    const isApi = API_CONTENT_TYPES.some(t => responseType.includes(t));
    const isHtml = responseType.includes("text/html");
    // Skip pure HTML pages (navigations), allow API or unknown
    if (isHtml && !isApi) return false;
  }

  return true;
}

// ─── Header Sanitization ─────────────────────────────────────────

const SENSITIVE_HEADERS = new Set([
  "authorization", "cookie", "set-cookie", "x-csrf-token",
  "x-xsrf-token", "x-api-key", "proxy-authorization",
  "www-authenticate", "x-auth-token"
]);

/**
 * Strip sensitive headers from a header list.
 * Returns sanitized copy — never mutates input.
 * 
 * @param {Array<{name: string, value: string}>} headers
 * @returns {Array<{name: string, value: string}>}
 */
export function sanitizeHeaders(headers) {
  if (!headers) return [];

  return headers
    .filter(h => !SENSITIVE_HEADERS.has(h.name.toLowerCase()))
    .map(h => ({ name: h.name, value: h.value }));
}

// ─── Auth Detection ──────────────────────────────────────────────

/**
 * Detect authentication scheme from request headers.
 * 
 * @param {Array<{name: string, value: string}>} headers
 * @returns {object|null} OpenAPI security scheme or null
 */
export function detectAuth(headers) {
  if (!headers) return null;

  for (const header of headers) {
    const name = header.name.toLowerCase();
    const value = header.value || "";

    // Bearer token
    if (name === "authorization" && /^bearer\s/i.test(value)) {
      return {
        type: "http",
        scheme: "bearer",
        description: "Bearer token detected in Authorization header"
      };
    }

    // Basic auth
    if (name === "authorization" && /^basic\s/i.test(value)) {
      return {
        type: "http",
        scheme: "basic",
        description: "Basic authentication detected"
      };
    }

    // API key in header
    if (name === "x-api-key" || name === "api-key") {
      return {
        type: "apiKey",
        in: "header",
        name: header.name,
        description: "API key detected in header"
      };
    }
  }

  // Check for API key in query params (via URL)
  return null;
}

/**
 * Detect API key in query parameters.
 */
export function detectQueryAuth(queryParams) {
  if (!queryParams) return null;

  const authParamNames = ["api_key", "apikey", "api-key", "key", "access_token", "token"];

  for (const param of queryParams) {
    if (authParamNames.includes(param.name.toLowerCase())) {
      return {
        type: "apiKey",
        in: "query",
        name: param.name,
        description: `API key detected in query parameter '${param.name}'`
      };
    }
  }

  return null;
}

// ─── Body Sanitization ───────────────────────────────────────────

const SENSITIVE_BODY_KEYS = new Set([
  "password", "passwd", "pwd", "secret", "token", "access_token",
  "refresh_token", "api_key", "credit_card", "card_number", "cvv",
  "ssn", "social_security", "private_key"
]);

/**
 * Deep-clone a JSON object, redacting sensitive fields.
 * 
 * @param {*} data - Parsed JSON body
 * @returns {*} Sanitized copy
 */
export function sanitizeBody(data) {
  if (data === null || data === undefined) return data;
  if (typeof data !== "object") return data;

  if (Array.isArray(data)) {
    return data.slice(0, 3).map(sanitizeBody); // Limit array samples
  }

  const result = {};
  for (const [key, value] of Object.entries(data)) {
    if (SENSITIVE_BODY_KEYS.has(key.toLowerCase())) {
      result[key] = "[REDACTED]";
    } else {
      result[key] = sanitizeBody(value);
    }
  }

  return result;
}

// ─── Utilities ───────────────────────────────────────────────────

function getContentType(headers) {
  if (!headers) return null;
  const ct = headers.find(h => h.name.toLowerCase() === "content-type");
  return ct ? ct.value.toLowerCase() : null;
}
