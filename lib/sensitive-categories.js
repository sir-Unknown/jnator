/**
 * Sensitive Field Categories
 *
 * Categories a user can assign to response fields in the inspector, the
 * type markers that replace values, and the rules that hold the assignments.
 *
 * A value is replaced by its type: "<str:8>" for text of eight characters,
 * "<int>", "<float>", "<bool>". A category is appended: "<str:8:name>".
 * Secrets become "<secret>", without type or length.
 *
 * Field paths: "values[].author.displayName". Array items add "[]", object
 * keys that are data (ids, dates) become "*".
 */

import { isDynamicKey } from "./schema-inference.js";

/** @typedef {{ id: string, label: string }} Category */

/** @type {Category[]} */
export const CATEGORIES = [
  { id: "name",         label: "Person name" },
  { id: "username",     label: "Username" },
  { id: "email",        label: "Email address" },
  { id: "phone",        label: "Phone number" },
  { id: "address",      label: "Address / location" },
  { id: "birthdate",    label: "Date of birth" },
  { id: "date",         label: "Date / time" },
  { id: "id",           label: "Identifier" },
  { id: "organization", label: "School / group / class" },
  { id: "text",         label: "Free text (title, message)" },
  { id: "url",          label: "URL / file link" },
  { id: "secret",       label: "Secret / token" },
  { id: "keep",         label: "Not sensitive (keep value)" }
];

export const CATEGORY_BY_ID = new Map(CATEGORIES.map(c => [c.id, c]));

/**
 * Type marker for a value: "<str:8>", "<int>", "<float>", "<bool>", with
 * ":<category>" appended when given. null and "" stay as they are, like
 * Home Assistant's redaction; "keep" returns the value; "secret" gives "<secret>".
 *
 * @param {*} value - A JSON primitive
 * @param {string} [categoryId]
 */
export function typeMarker(value, categoryId) {
  if (value === null || value === "" || categoryId === "keep") return value;
  if (categoryId === "secret") return "<secret>";

  const suffix = categoryId ? `:${categoryId}` : "";
  switch (typeof value) {
    case "string": return `<str:${[...value].length}${suffix}>`;
    case "number": return `<${Number.isInteger(value) ? "int" : "float"}${suffix}>`;
    case "boolean": return `<bool${suffix}>`;
    default: return value;
  }
}

// ─── Field paths ─────────────────────────────────────────────────

export function childPath(path, key) {
  const segment = isDynamicKey(key) ? "*" : key;
  return path ? `${path}.${segment}` : segment;
}

export function itemPath(path) {
  return `${path}[]`;
}

// ─── Rules ───────────────────────────────────────────────────────

/**
 * @typedef {object} SensitiveRules
 * @property {Object<string, Object<string, string>>} fields - endpoint key → response field path → category id
 * @property {Object<string, string>} keys - field name → category id, on every endpoint, request and response
 */

// Rule maps have no prototype, so field names like "constructor" are plain keys.

/** @returns {SensitiveRules} */
export function emptyRules() {
  return { fields: Object.create(null), keys: Object.create(null) };
}

/** Rules read from storage, with unknown categories dropped. */
export function parseRules(raw) {
  const rules = emptyRules();
  if (!raw || typeof raw !== "object") return rules;

  for (const [endpointKey, paths] of Object.entries(raw.fields || {})) {
    for (const [path, id] of Object.entries(paths || {})) {
      setFieldRule(rules, endpointKey, path, id);
    }
  }
  for (const [key, id] of Object.entries(raw.keys || {})) {
    setKeyRule(rules, key, id);
  }
  return rules;
}

export function setFieldRule(rules, endpointKey, path, id) {
  if (!CATEGORY_BY_ID.has(id)) return;
  (rules.fields[endpointKey] ??= Object.create(null))[path] = id;
}

export function deleteFieldRule(rules, endpointKey, path) {
  const fieldRules = rules.fields[endpointKey];
  if (!fieldRules) return;
  delete fieldRules[path];
  if (Object.keys(fieldRules).length === 0) delete rules.fields[endpointKey];
}

export function setKeyRule(rules, key, id) {
  if (key && CATEGORY_BY_ID.has(id)) rules.keys[key] = id;
}

export function deleteKeyRule(rules, key) {
  delete rules.keys[key];
}

/**
 * Category assigned to a field: a field rule wins over a key rule.
 *
 * @param {SensitiveRules} rules
 * @param {Object<string, string>|undefined} fieldRules - Field rules of the endpoint, or undefined
 * @param {string} path
 * @param {string} key - Field name ("" for array roots and data keys)
 * @returns {{ id: string, scope: "field"|"key" }|null}
 */
export function ruleFor(rules, fieldRules, path, key) {
  const fieldId = fieldRules?.[path];
  if (fieldId) return { id: fieldId, scope: "field" };
  const keyId = key ? rules.keys[key] : undefined;
  if (keyId) return { id: keyId, scope: "key" };
  return null;
}

/**
 * Copy of a schema with `x-sensitive: <category>` on marked properties.
 *
 * @param {object} schema
 * @param {SensitiveRules} rules
 * @param {Object<string, string>|undefined} fieldRules
 */
export function annotateSchema(schema, rules, fieldRules, path = "", key = "") {
  if (!schema || typeof schema !== "object") return schema;

  let result = schema;
  const rule = ruleFor(rules, fieldRules, path, key);
  if (rule && rule.id !== "keep") result = { ...result, "x-sensitive": rule.id };

  if (schema.properties) {
    const properties = {};
    for (const [k, s] of Object.entries(schema.properties)) {
      properties[k] = annotateSchema(s, rules, fieldRules, childPath(path, k), k);
    }
    result = { ...result, properties };
  }
  if (schema.items) {
    result = { ...result, items: annotateSchema(schema.items, rules, fieldRules, itemPath(path), key) };
  }
  if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
    result = {
      ...result,
      additionalProperties: annotateSchema(schema.additionalProperties, rules, fieldRules, childPath(path, "*"), "")
    };
  }
  if (schema.oneOf) {
    // Members share the path; the mark sits on the oneOf itself
    const members = schema.oneOf.map(s => {
      const { "x-sensitive": _, ...member } = annotateSchema(s, rules, fieldRules, path, key);
      return member;
    });
    result = { ...result, oneOf: members };
  }
  return result;
}
