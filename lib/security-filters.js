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

  // Status 0 is a request that never got an answer (blocked, cancelled, failed); there is nothing to describe
  if (!entry.response?.status) return false;

  // Check exclusion patterns
  for (const pattern of EXCLUDED_PATTERNS) {
    if (pattern.test(url)) return false;
  }

  // HTML only counts as a page: a navigation, a form post or a redirect.
  // Login and OAuth flows run through these. Other HTML (fragments) is skipped.
  const responseType = getContentType(entry.response?.headers);
  if (responseType) {
    const isApi = API_CONTENT_TYPES.some(t => responseType.includes(t));
    const isHtml = responseType.includes("text/html");
    if (isHtml && !isApi && !isPageRequest(entry)) return false;
  }

  return true;
}

/**
 * Whether an entry is a page: a document request (navigation or form post)
 * or a redirect (3xx).
 */
export function isPageRequest(entry) {
  const status = entry.response?.status || 0;
  if (status >= 300 && status < 400) return true;
  if (entry._resourceType === "document") return true;
  const fetchDest = entry.request?.headers?.find(h => h.name.toLowerCase() === "sec-fetch-dest");
  return fetchDest?.value === "document";
}

// ─── Header Sanitization ─────────────────────────────────────────

const SENSITIVE_HEADERS = new Set([
  "authorization", "cookie", "set-cookie", "x-csrf-token",
  "x-xsrf-token", "requestverificationtoken", "x-api-key", "proxy-authorization",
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

// ─── Body Key Rules ──────────────────────────────────────────────
//
// Keys are compared lowercased with "-" and "_" removed, so "access_token",
// "accessToken" and "Access-Token" all match "accesstoken".

/** Keys whose values are secrets: never inferred, "<secret>" in masked examples. */
const SENSITIVE_BODY_KEYS = new Set([
  "password", "passwd", "pwd", "secret", "clientsecret", "token",
  "accesstoken", "refreshtoken", "idtoken", "codeverifier", "apikey",
  "authorization", "auth", "bearer", "session", "sessionid", "cookie",
  "csrf", "csrftoken", "xsrf", "requestverificationtoken", "antiforgerytoken",
  "csrfmiddlewaretoken", "authenticitytoken", "ssn", "socialsecurity", "creditcard",
  "cardnumber", "cvv", "cvc", "pin", "privatekey"
]);

/**
 * Keys whose short code-like values are kept as `enum` in OpenAPI schemas.
 * Matched as a suffix: "type" also covers "postType".
 */
const SAFE_ENUM_KEY_SUFFIXES = [
  "type", "status", "state", "kind", "category", "visibility", "level",
  "priority", "role", "method", "language", "locale", "currency"
];

/** Short UPPER_SNAKE_CASE codes such as "PARENT" or "READ_ONLY". */
const ENUM_CODE_PATTERN = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;

/** Values allowed for safe enum keys: no whitespace, at most 40 characters. */
const ENUM_KEY_VALUE_PATTERN = /^[\w./+-]{1,40}$/;

/**
 * Random identifiers (an OAuth `state`, hex or base64 tokens) are long and
 * contain digits; status codes are words. A match is never an enum, even
 * under a key such as "state".
 */
const RANDOM_LIKE_PATTERN = /^(?=.*\d).{16,}$/;

export function normalizeKey(key) {
  return String(key).toLowerCase().replace(/[-_]/g, "");
}

/**
 * Whether a field name says its value identifies something: "id", "userId",
 * "user_id", "userID", "uuid", "guid". Words that merely end in "id" ("valid") do not count.
 */
export function isIdentifierKey(key) {
  const name = String(key);
  return /^id$/i.test(name) || /(?:[a-z0-9]Id|[_-]id|ID)$/.test(name) || /(?:uuid|guid)$/i.test(name);
}

export function isSensitiveKey(key) {
  return SENSITIVE_BODY_KEYS.has(normalizeKey(key));
}

function isEnumKey(key) {
  const k = normalizeKey(key);
  return SAFE_ENUM_KEY_SUFFIXES.some(suffix => k.endsWith(suffix));
}

/** The largest whole number that is still a code: a type, a status or a role is a small number, a timestamp or an id is not. */
const MAX_ENUM_INTEGER = 9999;

/**
 * A small whole number under a key such as "roleType" or "status": a code from a fixed set, not data.
 * @param {string} key
 * @param {*} value
 */
export function isEnumInteger(key, value) {
  return Number.isInteger(value) && Math.abs(value) <= MAX_ENUM_INTEGER && isEnumKey(key);
}

/**
 * Whether a value is a non-personal code that may appear in exports:
 * integers and code-like strings under an enum key, or UPPER_SNAKE_CASE
 * strings under any key.
 *
 * @param {string} key - Property or query parameter name ("" if none)
 * @param {*} value
 * @returns {boolean}
 */
export function isSafeEnumValue(key, value) {
  if (typeof value === "number") return isEnumInteger(key, value);
  if (typeof value !== "string" || RANDOM_LIKE_PATTERN.test(value)) return false;
  if (isEnumKey(key)) return ENUM_KEY_VALUE_PATTERN.test(value);
  return value.length >= 2 && value.length <= 40 && ENUM_CODE_PATTERN.test(value);
}

// ─── Utilities ───────────────────────────────────────────────────

function getContentType(headers) {
  if (!headers) return null;
  const ct = headers.find(h => h.name.toLowerCase() === "content-type");
  return ct ? ct.value.toLowerCase() : null;
}
