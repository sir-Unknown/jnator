/**
 * Value Inventory
 *
 * Every markable value in the captured bodies and queries, flattened and
 * listed once, with how often and where it occurs. Lets the panel review all
 * values at a glance and mark sensitive ones as exact values in bulk.
 */

import { markableBodies, forEachValue } from "./value-search.js";
import { urlTokens, urlParts, PART_LABELS } from "./url-parts.js";
import { isSensitiveKey } from "./security-filters.js";
import { hintFor, hintRank } from "./key-hints.js";
import { ruleFor, fieldRulesFor, valueKey } from "./sensitive-categories.js";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const NUMBER = /^-?\d+(?:\.\d+)?$/;

/** Kind of value, for grouping: a guess from its shape, not a verdict. */
export function classifyValue(value) {
  if (typeof value === "number") return "number";
  if (EMAIL.test(value)) return "email address";
  if (UUID.test(value)) return "UUID";
  if (DATE.test(value)) return "date";
  if (NUMBER.test(value)) return "number";
  if (urlTokens(value)) return "URL";
  return "text";
}

/**
 * @typedef {object} InventoryValue
 * @property {string} text - The value as a rule key (numbers as text)
 * @property {string} type - "email address", "UUID", "date", "number", "URL", "URL part" or "text"
 * @property {number} count - Occurrences
 * @property {string} name - Field name it occurs under most often ("" if none); for a URL part its kind, e.g. "URL host"
 * @property {"field"|"url-part"|""} nameKind - Whether `name` is a real field name that a name mark can use
 * @property {string[]} fields - Up to three "where: path" places, most frequent first
 * @property {number} moreFields - Places not listed
 * @property {string|null} hint - Category the field name (or else the shape of the value) suggests; a guess
 * @property {string|undefined} exact - Category of an exact-value mark
 * @property {number} ruled - Occurrences marked through their field or field name
 */

/**
 * @param {Map<string, object>} endpoints
 * @param {import("./sensitive-categories.js").SensitiveRules} rules
 * @param {{ endpointKey?: string, splitUrls?: boolean }} [options]
 *   `endpointKey` limits the scan to one endpoint; `splitUrls` also lists the parts of URL values
 * @returns {{ values: InventoryValue[], automaticSecrets: number }}
 *   Most frequent first. Values of fields that are secrets by name are not listed; they are only counted.
 */
export function collectValues(endpoints, rules, { endpointKey, splitUrls = false } = {}) {
  const found = new Map();
  let automaticSecrets = 0;

  function note(text, type, where, path, name, ruleScope, isPart = false) {
    let entry = found.get(text);
    if (!entry) {
      entry = { text, type, count: 0, fields: new Map(), names: new Map(), partNames: new Map(), ruled: 0 };
      found.set(text, entry);
    }
    if (entry.type === "URL part" && type !== "URL part") entry.type = type;
    entry.count++;
    const field = `${where}: ${path || "(root)"}`;
    entry.fields.set(field, (entry.fields.get(field) || 0) + 1);
    const names = isPart ? entry.partNames : entry.names;
    if (name) names.set(name, (names.get(name) || 0) + 1);
    if (ruleScope && ruleScope !== "value") entry.ruled++;
  }

  for (const [key, endpoint] of endpoints) {
    if (endpointKey && key !== endpointKey) continue;
    for (const snapshot of endpoint.snapshots) {
      for (const { where, body } of markableBodies(snapshot)) {
        const fieldRules = fieldRulesFor(rules, where, key);
        forEachValue(body, (value, path, name) => {
          const text = valueKey(value);
          if (text === null) return;
          if (name && isSensitiveKey(name)) {
            automaticSecrets++;
            return;
          }
          const scope = ruleFor(rules, fieldRules, path, name, value)?.scope;
          note(text, classifyValue(value), where, path, name, scope);
          if (splitUrls && typeof value === "string") {
            for (const part of urlParts(value)) {
              if (valueKey(part.text) !== null) {
                note(part.text, "URL part", where, path, `URL ${PART_LABELS[part.kind]}`, scope, true);
              }
            }
          }
        });
      }
    }
  }

  const top = (counts) => [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([item]) => item);
  const values = [...found.values()].map(entry => {
    const places = top(entry.fields);
    // A real field name wins over the kind of URL part the same text also occurs as
    const fieldName = top(entry.names)[0] || "";
    const partName = top(entry.partNames)[0] || "";
    return {
      text: entry.text, type: entry.type, count: entry.count, name: fieldName || partName,
      nameKind: fieldName ? "field" : partName ? "url-part" : "",
      hint: hintFor(fieldName, entry.type),
      fields: places.slice(0, 3), moreFields: Math.max(0, places.length - 3),
      exact: rules.values[entry.text], ruled: entry.ruled
    };
  }).sort((a, b) => b.count - a.count || a.text.localeCompare(b.text));
  return { values, automaticSecrets };
}

/**
 * Order values for review: `"az"` keeps them as they are (most frequent
 * first); `"sensitive"` puts the values whose field name or shape suggests
 * personal data first, most personal first, then the most frequent.
 *
 * @param {InventoryValue[]} values
 * @param {"az"|"sensitive"} sort
 * @returns {InventoryValue[]}
 */
export function rankValues(values, sort) {
  if (sort !== "sensitive") return values;
  return [...values].sort((a, b) => hintRank(b.hint) - hintRank(a.hint));
}

/**
 * Split grouped values over pages, in the order they are listed. A page holds
 * `size` values that still need review; values that are already marked
 * (`isDone`) do not count, so marking a value lets the next one move up
 * instead of leaving a gap. A page never holds more than `2 * size` rows,
 * even when everything on it is marked. A group that continues on the next
 * page is listed there again, with `continued` set.
 *
 * @template {{ values: object[] }} G
 * @param {G[]} groups
 * @param {(value: object) => boolean} isDone
 * @param {number} size
 * @returns {Array<Array<{ group: G, values: object[], continued: boolean }>>}
 */
export function paginate(groups, isDone, size) {
  const pages = [];
  let page = [], todo = 0, rows = 0;
  for (const group of groups) {
    let segment = null;
    group.values.forEach((value, i) => {
      const done = isDone(value);
      if (rows > 0 && (rows === size * 2 || (todo === size && !done))) {
        pages.push(page);
        page = []; todo = 0; rows = 0; segment = null;
      }
      if (!segment) {
        segment = { group, values: [], continued: i > 0 };
        page.push(segment);
      }
      segment.values.push(value);
      rows++;
      if (!done) todo++;
    });
  }
  if (page.length) pages.push(page);
  return pages;
}

/**
 * Group values by the field name they occur under most (`"field"`), by kind
 * (`"type"`), or not at all (`"none"`). Groups are sorted by label, or with
 * `sort` `"sensitive"` by how personal their most suggestive value looks,
 * then by label. Values keep the order they are given.
 *
 * @param {InventoryValue[]} values
 * @param {"field"|"type"|"none"} mode
 * @param {"az"|"sensitive"} [sort]
 * @returns {Array<{ label: string, key: string|null, hint: string|null, values: InventoryValue[] }>}
 *   `key` is the field name a name mark can use: set when grouping by field name and the label is a real field name.
 *   `hint` is the category its values suggest most strongly: set only when grouping by field name.
 */
export function groupValues(values, mode, sort = "az") {
  if (mode === "none") return [{ label: "", key: null, hint: null, values }];
  const groups = new Map();
  for (const value of values) {
    const label = mode === "type" ? value.type : value.name || "(no field name)";
    if (!groups.has(label)) groups.set(label, []);
    groups.get(label).push(value);
  }
  const result = [...groups].map(([label, grouped]) => {
    const strongest = grouped.reduce((best, value) => hintRank(value.hint) > hintRank(best?.hint) ? value : best, null);
    return {
      label,
      key: mode === "field" && grouped.every(value => value.nameKind === "field") ? label : null,
      hint: mode === "field" && strongest ? strongest.hint : null,
      rank: strongest ? hintRank(strongest.hint) : 0,
      values: grouped
    };
  });
  return result.sort((a, b) => (sort === "sensitive" ? b.rank - a.rank : 0) || a.label.localeCompare(b.label))
    .map(({ rank, ...group }) => group);
}
