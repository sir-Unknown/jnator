/**
 * Sensitive Field Categories
 *
 * Categories a user can assign to captured fields in the details, the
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
const CATEGORIES = [
  { id: "name",         label: "Person name" },
  { id: "username",     label: "Username" },
  { id: "email",        label: "Email address" },
  { id: "phone",        label: "Phone number" },
  { id: "address",      label: "Address / location" },
  { id: "birthdate",    label: "Date of birth" },
  { id: "date",         label: "Date / time" },
  { id: "id",           label: "Identifier" },
  { id: "organization", label: "Organization" },
  { id: "text",         label: "Free text (title, message)" },
  { id: "url",          label: "URL / file link" },
  { id: "secret",       label: "Secret / token" },
  { id: "keep",         label: "Not sensitive (keep value)" }
];

const CATEGORY_BY_ID = new Map(CATEGORIES.map(c => [c.id, c]));

/** Built-in and session-specific categories in display order. */
export function categoriesFor(rules) {
  return CATEGORIES.concat(rules.categories);
}

export function categoryById(rules, id) {
  return CATEGORY_BY_ID.get(id) || rules.categories.find(category => category.id === id);
}

/** Add a named category to this session; reuse an existing label. */
export function addCategory(rules, label) {
  if (typeof label !== "string" || !label.trim() || label.trim().length > 80) {
    throw new Error("Enter a category name of 1–80 characters.");
  }
  label = label.trim();
  const matchesLabel = category => category.label.toLowerCase() === label.toLowerCase();
  const existing = CATEGORIES.find(matchesLabel) || rules.categories.find(matchesLabel);
  if (existing) return existing;

  const slug = label.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-")
    .slice(0, 64).replace(/^-+|-+$/g, "") || "category";
  const base = `custom-${slug}`;
  let id = base;
  for (let suffix = 2; categoryById(rules, id); suffix++) id = `${base}-${suffix}`;
  const category = { id, label };
  rules.categories.push(category);
  return category;
}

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
 * @typedef {"request"|"response"|"query"} BodyKind
 *
 * @typedef {object} SensitiveRules
 * @property {Object<string, Object<string, string>>} response - endpoint key → response field path → category id
 * @property {Object<string, Object<string, string>>} request - endpoint key → request body field path → category id
 * @property {Object<string, Object<string, string>>} query - endpoint key → query param path → category id
 * @property {Object<string, string>} keys - field name → category id, everywhere
 * @property {Category[]} categories - custom definitions for this session and marks exports
 */

export const BODY_KINDS = ["response", "request", "query"];

// Rule maps have no prototype, so field names like "constructor" are plain keys.

/** @returns {SensitiveRules} */
export function emptyRules() {
  return {
    response: Object.create(null),
    request: Object.create(null),
    query: Object.create(null),
    keys: Object.create(null),
    categories: []
  };
}

/**
 * Add the valid rules of `raw` (an imported marks file) to `rules`; unknown
 * categories without a valid definition are dropped. Custom definitions are
 * imported first; conflicting ids are remapped without changing existing marks.
 * A rule in `raw` replaces the same rule in `rules`.
 * @returns {number} Rules added or replaced
 */
export function mergeRules(rules, raw) {
  if (!raw || typeof raw !== "object") return 0;
  let count = 0;
  const remapped = new Map();
  if (Array.isArray(raw.categories)) {
    for (const category of raw.categories) {
      if (!category || typeof category.id !== "string" || category.id.length > 96
        || !/^custom-[\p{L}\p{N}]+(?:-[\p{L}\p{N}]+)*$/u.test(category.id)
        || typeof category.label !== "string" || !category.label.trim() || category.label.trim().length > 80
        || remapped.has(category.id)) continue;
      const label = category.label.trim();
      const existing = categoryById(rules, category.id);
      if (existing && existing.label !== label) {
        remapped.set(category.id, addCategory(rules, label).id);
      } else {
        if (!existing) rules.categories.push({ id: category.id, label });
        remapped.set(category.id, category.id);
      }
    }
  }

  for (const where of BODY_KINDS) {
    for (const [endpointKey, paths] of Object.entries(raw[where] || {})) {
      for (const [path, id] of Object.entries(paths || {})) {
        if (setFieldRule(rules, where, endpointKey, path, remapped.get(id) || id)) count++;
      }
    }
  }
  for (const [key, id] of Object.entries(raw.keys || {})) {
    if (setKeyRule(rules, key, remapped.get(id) || id)) count++;
  }
  return count;
}

/** Field rules of one endpoint and body kind, or undefined. */
export function fieldRulesFor(rules, where, endpointKey) {
  return rules[where][endpointKey];
}

/** @returns {boolean} Whether the rule was stored */
export function setFieldRule(rules, where, endpointKey, path, id) {
  if (!BODY_KINDS.includes(where) || typeof path !== "string" || !categoryById(rules, id)) return false;
  (rules[where][endpointKey] ??= Object.create(null))[path] = id;
  return true;
}

export function deleteFieldRule(rules, where, endpointKey, path) {
  const fieldRules = rules[where][endpointKey];
  if (!fieldRules) return;
  delete fieldRules[path];
  if (Object.keys(fieldRules).length === 0) delete rules[where][endpointKey];
}

/** @returns {boolean} Whether the rule was stored */
export function setKeyRule(rules, key, id) {
  if (!key || typeof key !== "string" || !categoryById(rules, id)) return false;
  rules.keys[key] = id;
  return true;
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
