/**
 * Sensitive Field Categories
 *
 * Categories a user can assign to captured fields in the details, the
 * type markers that replace values, and the rules that hold the assignments.
 *
 * A value is replaced by its type: "<uuid>", "<email>", "<datetime>" and other standard formats
 * (see `stringKind`), "<str:8>" for any other text of eight characters,
 * "<int>", "<float>", "<bool>". A category is appended: "<str:8:name>".
 * Secrets become "<secret>", without type or length.
 *
 * Field paths: "values[].author.displayName". Array items add "[]", object
 * keys that are data (ids, dates) become "*".
 */

import { isDynamicKey } from "./schema-inference.js";
import { isSensitiveKey } from "./security-filters.js";
import { automaticCategory } from "./key-hints.js";

/** @typedef {{ id: string, label: string }} Category */

/** @type {Category[]} */
const CATEGORIES = [
  { id: "name",         label: "Person name" },
  { id: "username",     label: "Username" },
  { id: "email",        label: "Email address" },
  { id: "phone",        label: "Phone number" },
  { id: "address",      label: "Address / location" },
  { id: "ip",           label: "IP address" },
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

/** Hue per built-in category (degrees), spaced so neighbours in the list stay apart. "keep" is a neutral grey. */
const CATEGORY_HUES = {
  secret: 355, address: 25, ip: 335, id: 48, text: 80, phone: 120, url: 150, email: 178,
  name: 205, username: 232, organization: 258, birthdate: 285, date: 315
};

/**
 * Colour of a category as the value of a CSS custom property, for `hsl(var(--cat))` and
 * `hsl(var(--cat) / .2)`: "205 70% 62%". The colour belongs to the id, so it is the same
 * everywhere, after an import and in every session. Custom categories get a hue from their id.
 *
 * @param {string} id
 * @returns {string}
 */
export function categoryColor(id) {
  if (id === "keep") return "215 12% 62%";
  let hue = CATEGORY_HUES[id];
  if (hue === undefined) {
    let hash = 0;
    for (const char of String(id)) hash = (hash * 31 + char.codePointAt(0)) >>> 0;
    hue = hash % 360;
  }
  return `${hue} 70% 62%`;
}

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

/** A UUID in its standard 8-4-4-4-12 notation (RFC 9562), any version. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A JSON Web Token (RFC 7519): three base64url parts, the first starting like `{"`. */
const JWT = /^eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*$/;
/** A plain addr-spec (RFC 5322): local part, "@", domain with a dot. */
const EMAIL = /^[^\s@<>":/]+@[^\s@<>"/]+\.[^\s@<>"/]+$/;
const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
/** Dotted-decimal IPv4 (RFC 791 notation, as in RFC 3986). */
const IPV4 = new RegExp(`^(?:${OCTET}\\.){3}${OCTET}$`);
/** A calendar date (RFC 3339 full-date). */
const DATE = /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$/;
/** A date and time (RFC 3339 date-time; the offset and the seconds may be left out, as in ISO 8601). */
const DATETIME = /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])[Tt ](?:[01]\d|2[0-3]):[0-5]\d(?::(?:[0-5]\d|60)(?:\.\d+)?)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):?[0-5]\d)?$/;
/** Base64 with padding rules (RFC 4648 section 4). */
const BASE64 = /^(?:[A-Za-z0-9+/]{4})+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
/** Base64url (RFC 4648 section 5), usually without padding. */
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** IPv6 text notation (RFC 4291 section 2.2), with an optional zone (RFC 4007) or trailing IPv4 part. */
function isIpv6(text) {
  if (!text.includes(":")) return false;
  const [address, zone, ...rest] = text.split("%");
  if (rest.length > 0 || (zone !== undefined && !/^[A-Za-z0-9_.~-]+$/.test(zone))) return false;
  const sides = address.split("::");
  if (sides.length > 2) return false;
  const groups = sides.flatMap(side => (side === "" ? [] : side.split(":")));
  let count = groups.length;
  if (groups.length > 0 && groups.at(-1).includes(".")) {
    if (!IPV4.test(groups.pop())) return false;
    count += 1; // an IPv4 address stands for two groups
  }
  if (!groups.every(group => /^[0-9a-fA-F]{1,4}$/.test(group))) return false;
  return sides.length === 2 ? count < 8 : count === 8;
}

/**
 * Base64 is a guess from its shape: long enough, the right alphabet, and either padded
 * or a mix of digits, lower and upper case, so plain words and hex hashes are not taken for it.
 */
function base64Kind(text) {
  if (text.length < 16) return null;
  const mixed = /\d/.test(text) && /[a-z]/.test(text) && /[A-Z]/.test(text);
  if (BASE64.test(text) && (text.endsWith("=") || mixed)) return "base64";
  if (text.length >= 20 && /[-_]/.test(text) && BASE64URL.test(text) && mixed) return "base64url";
  return null;
}

/**
 * The format of a text, for its type marker: "uuid", "jwt", "email", "ipv4", "ipv6", "datetime",
 * "date", "base64", "base64url", or "str" for any other text. A guess from the shape alone;
 * these formats reveal nothing about the value.
 */
export function stringKind(text) {
  if (UUID.test(text)) return "uuid";
  if (JWT.test(text)) return "jwt";
  if (EMAIL.test(text)) return "email";
  if (IPV4.test(text)) return "ipv4";
  if (isIpv6(text)) return "ipv6";
  if (DATETIME.test(text)) return "datetime";
  if (DATE.test(text)) return "date";
  return base64Kind(text) || "str";
}

export const isUuid = (value) => typeof value === "string" && UUID.test(value);

/**
 * Type marker for a value: "<uuid>", "<email>", "<str:8>", "<int>", "<float>", "<bool>", with
 * "#<n>" after the type when `index` links equal values ("<uuid#1>", "<str:8#2>") and
 * ":<category>" appended when given. null and "" stay as they are, like
 * Home Assistant's redaction; "keep" returns the value; "secret" gives "<secret>".
 *
 * @param {*} value - A JSON primitive
 * @param {string} [categoryId]
 */
export function typeMarker(value, categoryId, index) {
  if (value === null || value === "" || categoryId === "keep") return value;
  if (categoryId === "secret") return "<secret>";

  const link = index === undefined ? "" : `#${index}`;
  // A category that only repeats the format ("<email>" for the Email address category) is left out
  const marker = (name, kind = name) => `<${name}${link}${categoryId && categoryId !== kind ? `:${categoryId}` : ""}>`;
  switch (typeof value) {
    case "string": {
      const kind = stringKind(value);
      // Only free text and encodings show their length; the other formats have a fixed shape or reveal it
      return marker(kind === "str" || kind.startsWith("base64") ? `${kind}:${[...value].length}` : kind, kind);
    }
    case "number": return marker(Number.isInteger(value) ? "int" : "float");
    case "boolean": return marker("bool");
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
 * @property {Object<string, string>} values - exact value (or URL part) text → category id, everywhere.
 *   Holds real values: kept in memory only, never exported or imported.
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
    values: Object.create(null),
    categories: []
  };
}

/** Longer values are never worth a rule of their own. */
const MAX_VALUE_RULE_LENGTH = 500;

/**
 * Rule key of a value that can be marked everywhere: non-empty text and
 * finite numbers. 123 and "123" share a key, as query params are text.
 *
 * @returns {string|null}
 */
export function valueKey(value) {
  if (typeof value === "string") return value !== "" && value.length <= MAX_VALUE_RULE_LENGTH ? value : null;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return null;
}

/** @returns {boolean} Whether the rule was stored */
export function setValueRule(rules, value, id) {
  const key = valueKey(value);
  if (key === null || !categoryById(rules, id)) return false;
  rules.values[key] = id;
  return true;
}

export function deleteValueRule(rules, text) {
  delete rules.values[text];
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

/** Whether `exportableRules` would hold anything: a field, name or exact-value-free mark, or a custom category. */
export function hasExportableRules(rules) {
  return rules.categories.length > 0 || Object.keys(rules.keys).length > 0
    || BODY_KINDS.some(where => Object.keys(rules[where]).length > 0);
}

/** Marks that are safe to share: everything but exact values and URL parts, which are real data. */
export function exportableRules(rules) {
  const { values: _values, ...shareable } = rules;
  return JSON.parse(JSON.stringify(shareable));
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
 * Category assigned to a field. The narrowest rule wins: the field itself,
 * then the exact value, then the field name, then what the field name makes
 * certain (a person's name, scope "automatic"). A kept value never unmasks a
 * field that is a secret by name.
 *
 * @param {SensitiveRules} rules
 * @param {Object<string, string>|undefined} fieldRules - Field rules of the endpoint, or undefined
 * @param {string} path
 * @param {string} key - Field name ("" for array roots and data keys)
 * @param {*} [value] - The primitive stored in the field, when known
 * @returns {{ id: string, scope: "field"|"value"|"key"|"automatic" }|null}
 */
export function ruleFor(rules, fieldRules, path, key, value) {
  const fieldId = fieldRules?.[path];
  if (fieldId) return { id: fieldId, scope: "field" };
  const text = valueKey(value);
  const valueId = text === null ? undefined : rules.values[text];
  if (valueId && !(valueId === "keep" && key && isSensitiveKey(key))) return { id: valueId, scope: "value" };
  const keyId = key ? rules.keys[key] : undefined;
  if (keyId) return { id: keyId, scope: "key" };
  const automatic = key && typeof value !== "boolean" ? automaticCategory(key) : null;
  return automatic ? { id: automatic, scope: "automatic" } : null;
}

/** The category of every field with this name that is set, or implied by the name; undefined when neither. */
export function keyDecision(rules, key) {
  return rules.keys[key] ?? automaticCategory(key) ?? undefined;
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
  // An automatic mark is for the values of a field: not for an object or list under that name
  const container = schema.properties || schema.items;
  if (rule && rule.id !== "keep" && !(rule.scope === "automatic" && container)) result = { ...result, "x-sensitive": rule.id };
  if (Array.isArray(schema.enum)) {
    // An inferred code that was marked as an exact value must not stay in the document
    const enumValues = schema.enum.filter(value => !rules.values[valueKey(value)]);
    if (enumValues.length !== schema.enum.length) {
      const { enum: _removed, ...withoutEnum } = result;
      result = enumValues.length ? { ...withoutEnum, enum: enumValues } : withoutEnum;
    }
  }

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
