/**
 * Global Overview
 *
 * The privacy review across all captured endpoints: which endpoints need
 * attention, which field names look sensitive and where, and what is marked.
 * Suggestions never change a rule.
 */

import { summarizePrivacy } from "./privacy-overview.js";
import { BODY_KINDS } from "./sensitive-categories.js";

/**
 * @typedef {object} KeySummary
 * @property {string} key - Field name
 * @property {string} categoryId - Suggested category (automatic secrets: "secret")
 * @property {number} endpoints - Endpoints where it occurs
 * @property {number} count - Occurrences
 */

/**
 * @param {Map<string, object>} endpoints
 * @param {import("./sensitive-categories.js").SensitiveRules} rules
 * @returns {{
 *   endpoints: Array<{ endpointKey: string, endpoint: object, marked: number, automatic: number, suggestions: number }>,
 *   keys: KeySummary[], automaticKeys: KeySummary[],
 *   totals: { endpoints: number, servers: number, requests: number, fieldMarks: number, nameMarks: number, valueMarks: number, categories: number }
 * }} Endpoints needing most attention first; keys on most endpoints first
 */
export function summarizeAll(endpoints, rules) {
  const rows = [];
  const suggested = new Map();
  const automatic = new Map();
  const servers = new Set();
  let requests = 0;

  const bump = (map, row, endpointKey) => {
    if (!row.key) return; // data keys and array roots have no name to mark
    let entry = map.get(row.key);
    if (!entry) {
      entry = { key: row.key, categoryId: row.categoryId, endpointKeys: new Set(), count: 0 };
      map.set(row.key, entry);
    }
    entry.endpointKeys.add(endpointKey);
    entry.count += row.count;
  };

  for (const [endpointKey, endpoint] of endpoints) {
    servers.add(endpoint.baseUrl);
    requests += endpoint.hitCount || 0;
    const { filtered, potential } = summarizePrivacy(endpoint, endpointKey, rules);
    const auto = filtered.filter(row => row.source === "automatic");
    rows.push({
      endpointKey, endpoint, marked: filtered.length - auto.length, automatic: auto.length, suggestions: potential.length
    });
    for (const row of potential) bump(suggested, row, endpointKey);
    for (const row of auto) bump(automatic, row, endpointKey);
  }

  const finish = map => [...map.values()]
    .map(({ endpointKeys, ...entry }) => ({ ...entry, endpoints: endpointKeys.size }))
    .sort((a, b) => b.endpoints - a.endpoints || b.count - a.count || a.key.localeCompare(b.key));

  return {
    endpoints: rows.sort((a, b) => b.suggestions - a.suggestions || b.automatic - a.automatic
      || a.endpoint.path.localeCompare(b.endpoint.path)),
    keys: finish(suggested),
    automaticKeys: finish(automatic),
    totals: {
      endpoints: endpoints.size,
      servers: servers.size,
      requests,
      fieldMarks: BODY_KINDS.reduce((sum, where) =>
        sum + Object.values(rules[where]).reduce((inner, paths) => inner + Object.keys(paths).length, 0), 0),
      nameMarks: Object.keys(rules.keys).length,
      valueMarks: Object.keys(rules.values).length,
      categories: rules.categories.length
    }
  };
}
