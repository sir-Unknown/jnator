/**
 * Fixture Anonymizer
 *
 * Turns captured request/response snapshots into shareable fixtures: the JSON
 * structure stays, every value is replaced by its type marker (see
 * `typeMarker`): "<str:8>" for text of eight characters, "<int>", "<float>",
 * "<bool>". The original value is gone; for text only the length remains.
 *
 * - null and "" stay as they are, like Home Assistant's redaction.
 * - A category set in the inspector is appended: "<str:8:name>". The category
 *   "keep" keeps the real value, "secret" gives "<secret>".
 * - Sensitive keys (password, token, …) become "<secret>" unless marked otherwise.
 * - Object keys that are data (ids, dates, names) are replaced by markers too.
 * - Arrays are cut to a few items.
 */

import { classifySegment } from "./normalizer.js";
import { isDynamicKey } from "./schema-inference.js";
import { isSensitiveKey } from "./security-filters.js";
import {
  childPath, itemPath, ruleFor, emptyRules, fieldRulesFor, typeMarker
} from "./sensitive-categories.js";

/** Array items kept per array in a fixture. */
const MAX_ARRAY_ITEMS = 3;

/**
 * Create an anonymizer for a rule set.
 *
 * @param {object} [options]
 * @param {import("./sensitive-categories.js").SensitiveRules} [options.rules] - Categories set in the inspector
 */
export function createAnonymizer({ rules = emptyRules() } = {}) {
  /** Marker for a primitive under `key` at `path`. */
  function replace(value, key, path, fieldRules) {
    const rule = ruleFor(rules, fieldRules, path, key);
    if (rule) return typeMarker(value, rule.id);
    if (key && isSensitiveKey(key)) return typeMarker(value, "secret");
    return typeMarker(value);
  }

  /** Marker for a string that holds a number or boolean (path segment, query value). */
  function replaceText(text, key) {
    if (/^-?\d+$/.test(text)) return replace(0, key, "", undefined);
    if (/^-?\d+\.\d+$/.test(text)) return replace(0.5, key, "", undefined);
    if (text === "true" || text === "false") return replace(true, key, "", undefined);
    return replace(text, key, "", undefined);
  }

  function walk(value, key, path, fieldRules) {
    if (Array.isArray(value)) {
      return value.slice(0, MAX_ARRAY_ITEMS).map(item => walk(item, key, itemPath(path), fieldRules));
    }

    if (value !== null && typeof value === "object") {
      const result = Object.create(null); // a "__proto__" key stays a plain key
      for (const [k, v] of Object.entries(value)) {
        const p = childPath(path, k);
        if (isDynamicKey(k)) {
          result[uniqueKey(result, String(typeMarker(k)))] = walk(v, "", p, fieldRules);
        } else if (isSensitiveKey(k) && v !== null && typeof v === "object" && !ruleFor(rules, fieldRules, p, k)) {
          result[k] = "<secret>";
        } else {
          result[k] = walk(v, k, p, fieldRules);
        }
      }
      return result;
    }

    return replace(value, key, path, fieldRules);
  }

  /**
   * Anonymize a parsed body with the endpoint's field rules for that body kind.
   *
   * @param {*} body
   * @param {{ endpointKey?: string, where?: import("./sensitive-categories.js").BodyKind }} [context]
   */
  function anonymizeBody(body, { endpointKey, where } = {}) {
    const fieldRules = where && endpointKey ? fieldRulesFor(rules, where, endpointKey) : undefined;
    return walk(body, "", "", fieldRules);
  }

  /** Anonymize one value as if it were stored under `key` (no field rules). */
  function anonymizeValue(value, key = "") {
    return walk(value, key, "", undefined);
  }

  /**
   * URL with dynamic path segments and query values replaced:
   * "https://api.example.com/users/<int>?q=<str:3>". Origin and static segments stay.
   */
  function anonymizeUrl(urlString) {
    let url;
    try { url = new URL(urlString); } catch { return typeMarker(urlString); }

    const path = url.pathname.split("/").map(segment => {
      let decoded;
      try { decoded = decodeURIComponent(segment); } catch { decoded = segment; }
      return classifySegment(decoded) ? replaceText(decoded, "") : segment;
    }).join("/");

    const query = [...url.searchParams].map(([name, value]) =>
      `${encodeURIComponent(name)}=${replaceText(value, name)}`);

    return `${url.origin}${path}${query.length ? `?${query.join("&")}` : ""}`;
  }

  return { anonymizeBody, anonymizeValue, anonymizeUrl };
}

/** "<str:5>", then "<str:5> #2", … when several data keys share a marker. */
function uniqueKey(target, marker) {
  if (!(marker in target)) return marker;
  let n = 2;
  while (`${marker} #${n}` in target) n++;
  return `${marker} #${n}`;
}

/**
 * Snapshots that become fixtures: per endpoint (sorted by key) and status
 * code, the most recent snapshot whose response body is JSON or empty.
 *
 * @param {Map<string, object>} endpoints
 * @returns {Array<{ endpointKey: string, endpoint: object, status: number, snapshot: object, response: * }>}
 */
function fixtureSnapshots(endpoints) {
  const result = [];
  const entries = [...endpoints].sort(([a], [b]) => a.localeCompare(b));

  for (const [endpointKey, endpoint] of entries) {
    const byStatus = new Map();
    for (const snapshot of endpoint.snapshots) {
      const response = parseResponse(snapshot.responseBody);
      if (response === undefined) continue;
      // An empty body never replaces a JSON one (getContent may still be pending)
      if (response === null && byStatus.has(snapshot.responseStatus)) continue;
      byStatus.set(snapshot.responseStatus, { snapshot, response });
    }

    for (const [status, { snapshot, response }] of [...byStatus].sort(([a], [b]) => a - b)) {
      result.push({ endpointKey, endpoint, status, snapshot, response });
    }
  }
  return result;
}

function serversOf(endpoints) {
  return [...new Set([...endpoints.values()].map(ep => ep.baseUrl))].sort();
}

/**
 * Build an anonymized fixture document from captured endpoints.
 *
 * @param {Map<string, object>} endpoints - Map of "METHOD path" → endpoint data (with `snapshots`)
 * @param {object} [options] - Passed to `createAnonymizer`
 * @returns {object} Fixture document
 */
export function buildFixtures(endpoints, options = {}) {
  const { anonymizeBody, anonymizeUrl } = createAnonymizer(options);

  const fixtures = fixtureSnapshots(endpoints).map(({ endpointKey, endpoint, status, snapshot, response }) => {
    const fixture = {
      method: endpoint.method.toUpperCase(),
      path: endpoint.path,
      url: anonymizeUrl(snapshot.url),
      status
    };

    const request = parseRequestBody(snapshot);
    const requestContext = { endpointKey, where: "request" };
    if (request.json !== undefined) fixture.requestBody = anonymizeBody(request.json, requestContext);
    if (request.form !== undefined) fixture.requestForm = anonymizeBody(request.form, requestContext);

    fixture.responseBody = response === null
      ? null
      : anonymizeBody(response, { endpointKey, where: "response" });
    return fixture;
  });

  return {
    generator: "Jnator fixtures",
    note: "Values replaced by type markers: <str:N> is text of N characters, <int>, <float>, <bool>.",
    servers: serversOf(endpoints),
    fixtures
  };
}

/**
 * The original, unmodified responses behind `buildFixtures`, for reference.
 * Same snapshots in the same order, so entry i matches fixture i. Holds real
 * data: request bodies and headers are left out, response bodies are complete.
 *
 * @param {Map<string, object>} endpoints
 * @returns {object} Originals document
 */
export function buildOriginals(endpoints) {
  const responses = fixtureSnapshots(endpoints).map(({ endpoint, status, snapshot, response }) => ({
    method: endpoint.method.toUpperCase(),
    path: endpoint.path,
    url: snapshot.url,
    status,
    capturedAt: new Date(snapshot.timestamp).toISOString(),
    responseBody: response
  }));

  return {
    generator: "Jnator original responses",
    note: "NOT anonymized: real response data, for reference only. Do not share.",
    servers: serversOf(endpoints),
    responses
  };
}

/** Parsed JSON body, `null` for an empty body, `undefined` when not JSON. */
function parseResponse(body) {
  if (body === null || body === undefined || body.trim() === "") return null;
  try { return JSON.parse(body); } catch { return undefined; }
}

/**
 * Parsed request body: `{ json }`, `{ form }` for form-urlencoded, or `{}`.
 * @param {{ body: string|null, headers?: Array<{name: string, value: string}> }} snapshot
 */
export function parseRequestBody(snapshot) {
  if (!snapshot.body) return {};

  const contentType = (snapshot.headers || [])
    .find(h => h.name.toLowerCase() === "content-type")?.value.toLowerCase() || "";

  if (contentType.includes("application/x-www-form-urlencoded")) {
    return { form: Object.fromEntries(new URLSearchParams(snapshot.body)) };
  }
  try { return { json: JSON.parse(snapshot.body) }; } catch { return {}; }
}
