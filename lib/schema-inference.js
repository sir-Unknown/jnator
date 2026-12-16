/**
 * JSON Schema Inference Engine
 *
 * Analyzes JSON payloads and produces JSON Schema (draft 2020-12 / OpenAPI 3.1).
 * Merges multiple samples into a unified schema with union types.
 *
 * Schemas describe structure only. Observed values never appear in them,
 * except non-personal codes accepted by `isSafeEnumValue`, which become `enum`.
 * Nullable fields use `type: [..., "null"]`; `required` lists the keys present
 * in every sample, null or not. Objects keyed by ids, dates or other data
 * become maps (`additionalProperties`), so those keys stay out of the schema.
 */

import { classifySegment } from "./normalizer.js";
import { isSensitiveKey, isSafeEnumValue } from "./security-filters.js";

/** Array items merged per sample; covers optional fields that only some items have. */
const ARRAY_SAMPLE_SIZE = 50;

/** An enum that grows past this many values is dropped: the field is free-form. */
const MAX_ENUM_VALUES = 20;

/**
 * Infer a JSON Schema from a JavaScript value.
 *
 * @param {*} value - The parsed JSON value
 * @param {string} [key] - Name of the property holding the value
 * @returns {object} JSON Schema object
 */
export function inferSchema(value, key = "") {
  if (value === null || value === undefined) {
    return { type: "null" };
  }

  if (typeof value === "boolean") {
    return { type: "boolean" };
  }

  if (typeof value === "number") {
    const schema = { type: Number.isInteger(value) ? "integer" : "number" };
    if (isSafeEnumValue(key, value)) schema.enum = [value];
    return schema;
  }

  if (typeof value === "string") {
    return inferStringSchema(value, key);
  }

  if (Array.isArray(value)) {
    return inferArraySchema(value, key);
  }

  if (typeof value === "object") {
    return inferObjectSchema(value);
  }

  return {};
}

/**
 * Detect a common string format.
 *
 * @param {string} value
 * @returns {string|null} JSON Schema format name
 */
export function detectStringFormat(value) {
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value)) return "date-time";
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) return "date";
  if (/^\d{2}:\d{2}(:\d{2})?$/.test(value)) return "time";
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)) return "email";
  if (/^https?:\/\//.test(value)) return "uri";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return "uuid";
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) return "ipv4";
  return null;
}

/**
 * Whether an object key is data rather than a field name: an id, uuid, hash,
 * date, email, URL or text with whitespace.
 *
 * @param {string} key
 * @returns {boolean}
 */
export function isDynamicKey(key) {
  if (/\s/.test(key) || detectStringFormat(key) !== null) return true;
  const kind = classifySegment(key);
  // Long camelCase field names look like tokens; require a digit for those
  return kind !== null && (kind !== "token" || /\d/.test(key));
}

function inferStringSchema(value, key) {
  const schema = { type: "string" };
  const format = detectStringFormat(value);
  if (format) {
    schema.format = format;
  } else if (isSafeEnumValue(key, value)) {
    schema.enum = [value];
  }
  return schema;
}

function inferArraySchema(arr, key) {
  let items = {};
  const sampleSize = Math.min(arr.length, ARRAY_SAMPLE_SIZE);
  for (let i = 0; i < sampleSize; i++) {
    items = mergeSchemas(items, inferSchema(arr[i], key));
  }
  return { type: "array", items };
}

function inferObjectSchema(obj) {
  if (Object.keys(obj).some(isDynamicKey)) {
    let values = {};
    for (const value of Object.values(obj)) {
      values = mergeSchemas(values, inferSchema(value));
    }
    return { type: "object", additionalProperties: values };
  }

  const properties = {};
  const required = [];

  for (const [key, value] of Object.entries(obj)) {
    properties[key] = isSensitiveKey(key)
      ? { description: "Sensitive field; type not inferred" }
      : inferSchema(value, key);
    required.push(key);
  }

  const schema = { type: "object", properties };
  if (required.length > 0) {
    schema.required = required;
  }

  return schema;
}

// ─── Merging ─────────────────────────────────────────────────────

/**
 * Merge two schemas into a unified one (union).
 * Useful when seeing multiple responses for the same endpoint.
 */
export function mergeSchemas(a, b) {
  if (isEmpty(a)) return b;
  if (isEmpty(b)) return a;

  const nullable = acceptsNull(a) || acceptsNull(b);
  const merged = mergeNonNull(withoutNull(a), withoutNull(b));
  return nullable ? withNull(merged) : merged;
}

function isEmpty(schema) {
  return !schema || Object.keys(schema).length === 0;
}

function typesOf(schema) {
  if (schema.type === undefined) return [];
  return Array.isArray(schema.type) ? schema.type : [schema.type];
}

function isNullSchema(schema) {
  return schema.type === "null";
}

function acceptsNull(schema) {
  if (schema.oneOf) return schema.oneOf.some(isNullSchema);
  return typesOf(schema).includes("null");
}

/** Schema without its null alternative; `null` when it only accepts null. */
function withoutNull(schema) {
  if (schema.oneOf) {
    const members = schema.oneOf.filter(s => !isNullSchema(s));
    if (members.length === 0) return null;
    if (members.length === 1) return members[0];
    return { ...schema, oneOf: members };
  }

  const types = typesOf(schema);
  if (!types.includes("null")) return schema;

  const rest = types.filter(t => t !== "null");
  if (rest.length === 0) return null;
  return { ...schema, type: rest.length === 1 ? rest[0] : rest };
}

function withNull(schema) {
  if (schema === null) return { type: "null" };
  if (schema.oneOf) return { ...schema, oneOf: [...schema.oneOf, { type: "null" }] };
  if (schema.type === undefined) return schema; // untyped already accepts null
  return { ...schema, type: [...typesOf(schema), "null"] };
}

function mergeNonNull(a, b) {
  if (a === null) return b;
  if (b === null) return a;

  // An untyped schema (sensitive field) accepts anything
  if (a.type === undefined && !a.oneOf) return a;
  if (b.type === undefined && !b.oneOf) return b;

  if (!a.oneOf && !b.oneOf && a.type === b.type) {
    if (a.type === "object") return mergeObjectSchemas(a, b);
    if (a.type === "array") {
      return { type: "array", items: mergeSchemas(a.items || {}, b.items || {}) };
    }
    return mergePrimitiveSchemas(a, b);
  }

  // Different types — use oneOf
  const seen = new Set();
  const schemas = [];
  for (const schema of [a, b]) {
    for (const member of schema.oneOf || [schema]) {
      const key = JSON.stringify(member);
      if (!seen.has(key)) {
        seen.add(key);
        schemas.push(member);
      }
    }
  }

  return schemas.length === 1 ? schemas[0] : { oneOf: schemas };
}

function mergePrimitiveSchemas(a, b) {
  const merged = { type: a.type };
  if (a.format && a.format === b.format) merged.format = a.format;

  // Keep an enum only while every sample is a safe code
  if (a.enum && b.enum) {
    const values = [...new Set([...a.enum, ...b.enum])];
    if (values.length <= MAX_ENUM_VALUES) merged.enum = values;
  }

  return merged;
}

function mergeObjectSchemas(a, b) {
  // A map absorbs every value schema of the other side
  if (a.additionalProperties || b.additionalProperties) {
    let values = {};
    for (const schema of [a, b]) {
      if (schema.additionalProperties) values = mergeSchemas(values, schema.additionalProperties);
      for (const property of Object.values(schema.properties || {})) {
        values = mergeSchemas(values, property);
      }
    }
    return { type: "object", additionalProperties: values };
  }

  const properties = { ...a.properties };

  for (const [key, schema] of Object.entries(b.properties || {})) {
    properties[key] = properties[key] ? mergeSchemas(properties[key], schema) : schema;
  }

  // Required = intersection (only fields present in BOTH)
  const reqB = new Set(b.required || []);
  const required = (a.required || []).filter(k => reqB.has(k));

  const merged = { type: "object", properties };
  if (required.length > 0) merged.required = required;

  return merged;
}
