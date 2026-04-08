/**
 * JSON Schema Inference Engine
 * 
 * Analyzes JSON payloads and produces JSON Schema (draft 2020-12 compatible).
 * Merges multiple samples into a unified schema with union types.
 */

/**
 * Infer a JSON Schema from a JavaScript value.
 * 
 * @param {*} value - The parsed JSON value
 * @returns {object} JSON Schema object
 */
export function inferSchema(value) {
  if (value === null || value === undefined) {
    return { nullable: true };
  }

  const type = typeof value;

  if (type === "boolean") {
    return { type: "boolean" };
  }

  if (type === "number") {
    return Number.isInteger(value)
      ? { type: "integer", example: value }
      : { type: "number", example: value };
  }

  if (type === "string") {
    return inferStringSchema(value);
  }

  if (Array.isArray(value)) {
    return inferArraySchema(value);
  }

  if (type === "object") {
    return inferObjectSchema(value);
  }

  return {};
}

/**
 * Infer schema for string values, detecting common formats.
 */
function inferStringSchema(value) {
  const schema = { type: "string" };

  // Detect common string formats
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value)) {
    schema.format = "date-time";
  } else if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    schema.format = "date";
  } else if (/^[^@]+@[^@]+\.[^@]+$/.test(value)) {
    schema.format = "email";
  } else if (/^https?:\/\//.test(value)) {
    schema.format = "uri";
  } else if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) {
    schema.format = "uuid";
  } else if (/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) {
    schema.format = "ipv4";
  }

  // Only add example if it's short and not sensitive-looking
  if (value.length <= 50 && !looksLikeSensitive(value)) {
    schema.example = value;
  }

  return schema;
}

/**
 * Infer schema for arrays.
 */
function inferArraySchema(arr) {
  if (arr.length === 0) {
    return { type: "array", items: {} };
  }

  // Infer schema from first few items and merge
  const sampleSize = Math.min(arr.length, 5);
  let mergedItems = inferSchema(arr[0]);

  for (let i = 1; i < sampleSize; i++) {
    mergedItems = mergeSchemas(mergedItems, inferSchema(arr[i]));
  }

  return { type: "array", items: mergedItems };
}

/**
 * Infer schema for objects.
 */
function inferObjectSchema(obj) {
  const properties = {};
  const required = [];

  for (const [key, value] of Object.entries(obj)) {
    // Skip sensitive-looking keys
    if (isSensitiveKey(key)) continue;

    properties[key] = inferSchema(value);
    if (value !== null && value !== undefined) {
      required.push(key);
    }
  }

  const schema = { type: "object", properties };
  if (required.length > 0) {
    schema.required = required;
  }

  return schema;
}

/**
 * Merge two schemas into a unified one (union).
 * Useful when seeing multiple responses for the same endpoint.
 */
export function mergeSchemas(a, b) {
  if (!a || Object.keys(a).length === 0) return b;
  if (!b || Object.keys(b).length === 0) return a;

  // Same type — merge deeper
  if (a.type === b.type) {
    if (a.type === "object") {
      return mergeObjectSchemas(a, b);
    }
    if (a.type === "array") {
      return {
        type: "array",
        items: mergeSchemas(a.items || {}, b.items || {})
      };
    }
    // Primitive types — keep format if both agree
    const merged = { type: a.type };
    if (a.format && a.format === b.format) merged.format = a.format;
    if (a.example !== undefined) merged.example = a.example;
    return merged;
  }

  // Different types — use oneOf
  const types = new Set();
  const schemas = [];

  for (const schema of [a, b]) {
    if (schema.oneOf) {
      schema.oneOf.forEach(s => {
        const key = JSON.stringify(s);
        if (!types.has(key)) {
          types.add(key);
          schemas.push(s);
        }
      });
    } else {
      const key = JSON.stringify(schema);
      if (!types.has(key)) {
        types.add(key);
        schemas.push(schema);
      }
    }
  }

  return schemas.length === 1 ? schemas[0] : { oneOf: schemas };
}

/**
 * Merge two object schemas.
 */
function mergeObjectSchemas(a, b) {
  const properties = { ...a.properties };

  for (const [key, schema] of Object.entries(b.properties || {})) {
    if (properties[key]) {
      properties[key] = mergeSchemas(properties[key], schema);
    } else {
      properties[key] = schema;
    }
  }

  // Required = intersection (only fields present in BOTH)
  const reqA = new Set(a.required || []);
  const reqB = new Set(b.required || []);
  const required = [...reqA].filter(k => reqB.has(k));

  const merged = { type: "object", properties };
  if (required.length > 0) merged.required = required;

  return merged;
}

// ─── Sensitive data detection ────────────────────────────────────

const SENSITIVE_KEYS = new Set([
  "password", "passwd", "pwd", "secret", "token", "access_token",
  "refresh_token", "api_key", "apikey", "api-key", "authorization",
  "auth", "session", "sessionid", "session_id", "cookie", "csrf",
  "csrftoken", "csrf_token", "xsrf", "ssn", "social_security",
  "credit_card", "card_number", "cvv", "cvc", "pin", "private_key",
  "privatekey", "private-key", "bearer"
]);

function isSensitiveKey(key) {
  return SENSITIVE_KEYS.has(key.toLowerCase().replace(/[-_]/g, ""));
}

function looksLikeSensitive(value) {
  // Long random-looking strings could be tokens
  if (value.length > 40 && /^[A-Za-z0-9+/=_-]+$/.test(value)) return true;
  // JWT-like
  if (/^eyJ[A-Za-z0-9_-]+\./.test(value)) return true;
  return false;
}
