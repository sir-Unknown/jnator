/**
 * URL Path Normalizer
 * 
 * Detects dynamic path segments and replaces them with OpenAPI-style
 * path parameters. Handles UUIDs, numeric IDs, slugs, and more.
 */

// Patterns ordered from most specific to least specific
const DYNAMIC_PATTERNS = [
  // UUIDs (v4 and others)
  {
    regex: /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i,
    name: "uuid"
  },
  // MongoDB ObjectIds (24 hex chars)
  {
    regex: /^[0-9a-f]{24}$/i,
    name: "id"
  },
  // Long hex strings (hashes, tokens — 16+ hex chars)
  {
    regex: /^[0-9a-f]{16,}$/i,
    name: "hash"
  },
  // Numeric IDs, also several joined by underscores ("18395_469526", a chat between two ids)
  {
    regex: /^\d+(?:_\d+)*$/,
    name: "id"
  },
  // Base64-ish tokens (long alphanumeric with mixed case)
  {
    regex: /^[A-Za-z0-9_-]{20,}$/,
    name: "token"
  }
];

/**
 * Classify a path segment as dynamic.
 *
 * @param {string} segment
 * @returns {"uuid"|"id"|"hash"|"token"|null} Pattern name, or null for a static segment
 */
export function classifySegment(segment) {
  for (const pattern of DYNAMIC_PATTERNS) {
    if (pattern.regex.test(segment)) return pattern.name;
  }
  return null;
}

/**
 * Normalize a URL pathname by replacing dynamic segments with {param} placeholders.
 * 
 * @param {string} pathname - The URL pathname (e.g., "/api/users/123/posts/456")
 * @returns {{ normalized: string, params: Array<{name: string, in: string, segment: string}> }}
 */
export function normalizePath(pathname) {
  const segments = pathname.split("/").filter(Boolean);
  const params = [];
  let paramCounters = {};
  const normalized = [];

  segments.forEach((segment, index) => {
    const kind = classifySegment(segment);
    if (!kind) {
      normalized.push(segment);
      return;
    }

    // Name the parameter after the segment before it: the placeholder it became, not its raw text. After
    // another id the raw text is data ("/users/5/5" must not give "{5Id}"), and it would end up in exports.
    const context = index > 0 ? normalized[index - 1] : "";
    const baseName = deriveParamName(context, kind);

    // Handle duplicate param names
    paramCounters[baseName] = (paramCounters[baseName] || 0) + 1;
    const paramName = paramCounters[baseName] > 1
      ? `${baseName}${paramCounters[baseName]}`
      : baseName;

    // `example` is shown in the live panel only; generateSpec strips it
    params.push({
      name: paramName,
      in: "path",
      required: true,
      schema: { type: /^\d+$/.test(segment) ? "integer" : "string" },
      example: segment
    });

    normalized.push(`{${paramName}}`);
  });

  return {
    normalized: "/" + normalized.join("/"),
    params
  };
}

/**
 * Derive a meaningful parameter name from context.
 * e.g., "users" → "userId", "posts" → "postId"
 */
function deriveParamName(contextSegment, fallbackType) {
  if (!contextSegment || contextSegment.startsWith("{")) {
    return fallbackType;
  }

  // Singularize common English plurals
  let singular = contextSegment;
  if (singular.endsWith("ies")) {
    singular = singular.slice(0, -3) + "y";
  } else if (singular.endsWith("ses") || singular.endsWith("xes") || singular.endsWith("zes")) {
    singular = singular.slice(0, -2);
  } else if (singular.endsWith("s") && !singular.endsWith("ss")) {
    singular = singular.slice(0, -1);
  }

  // Capitalize and append type suffix
  const capitalized = singular.charAt(0).toUpperCase() + singular.slice(1);
  
  if (fallbackType === "id") {
    return `${singular}Id`;
  }
  return `${singular}${capitalized !== singular ? capitalized : ""}${fallbackType.charAt(0).toUpperCase() + fallbackType.slice(1)}`;
}

/**
 * Extract the base URL (scheme + host) from a full URL string.
 */
export function extractBaseUrl(urlString) {
  try {
    const url = new URL(urlString);
    return `${url.protocol}//${url.host}`;
  } catch {
    return null;
  }
}

/**
 * Parse query string parameters into OpenAPI parameter objects.
 */
export function parseQueryParams(queryString) {
  if (!queryString || queryString.length === 0) return [];

  return queryString.map(q => ({
    name: q.name,
    in: "query",
    required: false,
    schema: inferPrimitiveType(q.value),
    example: q.value
  }));
}

/**
 * Infer basic type from a string value.
 */
function inferPrimitiveType(value) {
  if (value === "true" || value === "false") return { type: "boolean" };
  if (/^\d+$/.test(value)) return { type: "integer" };
  if (/^\d+\.\d+$/.test(value)) return { type: "number" };
  return { type: "string" };
}
