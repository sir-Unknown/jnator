/**
 * Value Search
 *
 * Finds captured values that contain a search text, across response bodies,
 * request bodies and query params, with the field paths marks use. Lets the
 * panel mark every field holding, say, an email address in one go.
 */

import { isDynamicKey } from "./schema-inference.js";
import { childPath, itemPath } from "./sensitive-categories.js";
import { parseRequestBody } from "./masked-examples.js";
import { urlParams } from "./form-params.js";

/** Shorter search texts match too much to be useful. */
export const MIN_VALUE_QUERY = 3;

/**
 * Visit every primitive of a parsed body or params object with its field
 * path and key, the way marks address fields: array items add "[]", data
 * keys become "*" with an empty key.
 *
 * @param {*} value
 * @param {(value: string|number|boolean, path: string, key: string) => void} visit
 */
export function forEachValue(value, visit, path = "", key = "") {
  if (Array.isArray(value)) {
    for (const item of value) forEachValue(item, visit, itemPath(path), key);
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      forEachValue(v, visit, childPath(path, k), isDynamicKey(k) ? "" : k);
    }
    return;
  }
  if (value !== null && value !== undefined) visit(value, path, key);
}

/** Parsed markable bodies per snapshot; recomputed when the response body arrives. */
const bodyCache = new WeakMap();

/**
 * @returns {Array<{ where: import("./sensitive-categories.js").BodyKind, body: *, params?: boolean }>}
 */
export function markableBodies(snapshot) {
  const cached = bodyCache.get(snapshot);
  if (cached && cached.responseBody === snapshot.responseBody) return cached.bodies;

  const bodies = [];
  if (snapshot.responseBody) {
    try { bodies.push({ where: "response", body: JSON.parse(snapshot.responseBody) }); } catch { /* not JSON */ }
  }
  const request = parseRequestBody(snapshot);
  if ("json" in request) bodies.push({ where: "request", body: request.json });
  else if (request.form) bodies.push({ where: "request", body: request.form, params: true });
  const query = urlParams(snapshot.url);
  if (Object.keys(query).length > 0) bodies.push({ where: "query", body: query, params: true });

  bodyCache.set(snapshot, { responseBody: snapshot.responseBody, bodies });
  return bodies;
}

/**
 * @typedef {object} ValueMatch
 * @property {string} endpointKey
 * @property {string} method
 * @property {string} endpointPath
 * @property {import("./sensitive-categories.js").BodyKind} where
 * @property {string} path - Field path, as used by marks
 * @property {string} key - Field name ("" for array roots and data keys)
 * @property {string} sample - A matching value
 * @property {number} count - Matching values seen at this field
 */

/**
 * Fields whose value contains `query` (case-insensitive), one entry per
 * endpoint, body kind and field path, over all kept snapshots.
 *
 * @param {Map<string, object>} endpoints
 * @param {string} query
 * @returns {ValueMatch[]}
 */
export function findValueMatches(endpoints, query) {
  const needle = query.trim().toLowerCase();
  if (needle.length < MIN_VALUE_QUERY) return [];

  const matches = new Map();
  for (const [endpointKey, endpoint] of endpoints) {
    for (const snapshot of endpoint.snapshots) {
      for (const { where, body } of markableBodies(snapshot)) {
        forEachValue(body, (value, path, key) => {
          const text = String(value);
          if (!text.toLowerCase().includes(needle)) return;

          const id = `${endpointKey}\u0000${where}\u0000${path}`;
          const match = matches.get(id);
          if (match) {
            match.count++;
          } else {
            matches.set(id, {
              endpointKey, method: endpoint.method, endpointPath: endpoint.path,
              where, path, key, sample: text, count: 1
            });
          }
        });
      }
    }
  }
  return [...matches.values()];
}
