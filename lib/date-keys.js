/**
 * Date Fields
 *
 * Every field name whose values are dates, with how often it occurs and where.
 * Dates are mostly harmless, but a date of birth is not, and the shape of a value
 * cannot tell them apart: the field name can. So the review is per field name,
 * with fields that are (a part of) a date of birth first.
 */

import { markableBodies } from "./value-search.js";
import { isDynamicKey } from "./schema-inference.js";
import { isSensitiveKey } from "./security-filters.js";
import { isBirthKey } from "./key-hints.js";
import { stringKind, keyDecision } from "./sensitive-categories.js";

/** Day-first, month-first and slash-separated dates that stringKind does not know. */
const OTHER_DATE_FORMATS = [/^\d{1,2}[-/.]\d{1,2}[-/.]\d{4}$/, /^\d{4}[/.]\d{1,2}[/.]\d{1,2}$/];

/** Examples kept per field name. */
const MAX_EXAMPLES = 3;

/**
 * How a value looks, if it is a date.
 * @returns {"date"|"date-time"|"date (other format)"|null}
 */
export function dateShape(value) {
  if (typeof value !== "string") return null;
  const kind = stringKind(value);
  if (kind === "date") return "date";
  if (kind === "datetime") return "date-time";
  return OTHER_DATE_FORMATS.some(format => format.test(value)) ? "date (other format)" : null;
}

/** What a value is when it is not a date, for fields that are listed because of their name. */
function plainShape(value) {
  return typeof value === "string" ? "text" : typeof value;
}

/**
 * Visit the primitives with their field name. Secrets by name are skipped whole, the way masked
 * exports treat them, and data keys (ids, dates as keys) have no name to review.
 */
function walk(value, key, secret, visit) {
  if (Array.isArray(value)) {
    for (const item of value) walk(item, key, secret, visit);
  } else if (value !== null && typeof value === "object") {
    for (const [name, child] of Object.entries(value)) {
      const field = isDynamicKey(name) ? "" : name;
      walk(child, field, secret || (field !== "" && isSensitiveKey(field)), visit);
    }
  } else if (value !== null && value !== undefined && !secret) {
    visit(value, key);
  }
}

/**
 * @typedef {object} DateField
 * @property {string} key - Field name
 * @property {boolean} birth - The name says it is (a part of) a date of birth
 * @property {number} count - Occurrences of dates; of every value for a date of birth field
 * @property {Array<[string, number]>} formats - How the values look, most frequent first
 * @property {number} endpoints - Endpoints it occurs in
 * @property {string[]} examples - Up to three different values, first seen first
 * @property {string|undefined} decision - Category of a mark on this name ("keep": not sensitive)
 */

/**
 * @param {Map<string, object>} endpoints
 * @param {import("./sensitive-categories.js").SensitiveRules} rules
 * @param {{ endpointKey?: string }} [options] `endpointKey` limits the scan to one endpoint
 * @returns {{ fields: DateField[] }}
 *   A field is listed when one of its values is a date, or when its name says it is a date of birth
 *   (birthMonth: 5). Fields of a date of birth first, then A–Z.
 */
export function collectDateFields(endpoints, rules, { endpointKey } = {}) {
  const found = new Map();

  for (const [key, endpoint] of endpoints) {
    if (endpointKey && key !== endpointKey) continue;
    for (const snapshot of endpoint.snapshots) {
      for (const { body } of markableBodies(snapshot)) {
        walk(body, "", false, (value, name) => {
          if (!name) return; // the root and array roots have no field name
          const shape = dateShape(value);
          const birth = isBirthKey(name);
          if (!shape && !birth) return;

          let entry = found.get(name);
          if (!entry) {
            entry = { key: name, birth, count: 0, formats: new Map(), endpointKeys: new Set(), examples: [] };
            found.set(name, entry);
          }
          entry.count++;
          entry.endpointKeys.add(key);
          const format = shape || plainShape(value);
          entry.formats.set(format, (entry.formats.get(format) || 0) + 1);
          const text = String(value);
          if (entry.examples.length < MAX_EXAMPLES && !entry.examples.includes(text)) entry.examples.push(text);
        });
      }
    }
  }

  const fields = [...found.values()].map(({ endpointKeys, formats, ...entry }) => ({
    ...entry,
    formats: [...formats].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
    endpoints: endpointKeys.size,
    decision: keyDecision(rules, entry.key)
  }));
  // Case-insensitive A–Z; names that differ only by case keep a fixed order, whatever the language of the browser
  fields.sort((a, b) => Number(b.birth) - Number(a.birth)
    || a.key.localeCompare(b.key, "en", { sensitivity: "base" }) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return { fields };
}
