/**
 * Masked Examples
 *
 * Turns captured request/response snapshots into shareable examples: the
 * structure stays, every value is replaced by its type marker (see
 * `typeMarker`): "<str:8>" for text of eight characters, "<int>", "<float>",
 * "<bool>". The original value is gone; for text only the length remains.
 *
 * - null and "" stay as they are, like Home Assistant's redaction.
 * - A category set in the inspector is appended: "<str:8:name>". The category
 *   "keep" keeps the real value, "secret" gives "<secret>".
 * - Sensitive keys (password, token, …) become "<secret>" unless marked otherwise.
 * - Object keys that are data (ids, dates, names) are replaced by markers too.
 * - Arrays keep the first 3 items, or one example of each distinct structure in compact mode.
 * - Query strings and form bodies become structured params; a param holding a
 *   URL with its own query (OAuth `ReturnUrl`) is expanded to `{ url, query }`.
 * - Pages (HTML) keep their content type; the body becomes "<str:N>".
 *   Redirects record where they lead.
 */

import { classifySegment } from "./normalizer.js";
import { isDynamicKey } from "./schema-inference.js";
import { isSensitiveKey, isIdentifierKey, isEnumInteger } from "./security-filters.js";
import { parseParams, urlParams, typedParamValue } from "./form-params.js";
import { urlTokens, isAbsoluteUrl } from "./url-parts.js";
import {
  childPath, itemPath, ruleFor, emptyRules, fieldRulesFor, typeMarker, isUuid
} from "./sensitive-categories.js";

/** Array items kept per array in an example. */
const MAX_ARRAY_ITEMS = 3;

/** Keys and JSON types only; values, object key order and list repetitions do not change the structure. */
function structureOf(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) {
    const shapes = new Set();
    for (const item of value) shapes.add(structureOf(item));
    return `array[${[...shapes].sort().join(",")}]`;
  }
  if (typeof value === "object") {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${structureOf(value[key])}`).join(",")}}`;
  }
  return typeof value === "number" && Number.isInteger(value) ? "integer" : typeof value;
}

/**
 * Create an anonymizer for a rule set.
 *
 * @param {object} [options]
 * @param {import("./sensitive-categories.js").SensitiveRules} [options.rules] - Categories set in the details
 * @param {boolean} [options.compactArrays=false] - Keep one example of every array item structure instead of the first 3
 * @param {boolean} [options.urlStructure=true] - Keep the structure of "scheme://" URLs readable: host, static path
 *   segments and parameter names stay; ids, parameter values, user info and fragments are masked
 * @param {boolean} [options.linkIds=true] - Number identifiers (UUIDs, identifier fields, the "Identifier" category,
 *   id path segments) per distinct value, so equal ids get equal markers: "<uuid#1>", "<int#2>"
 */
export function createAnonymizer({ rules = emptyRules(), compactArrays = false, urlStructure = true, linkIds = true } = {}) {
  const hasValueRules = Object.keys(rules.values).length > 0;

  // Link numbers are handed out in the order the values are masked, one per distinct value
  const linkNumbers = new Map();

  /**
   * The link number of a value that identifies something, or undefined.
   * @param {*} value
   * @param {string} key - Field name
   * @param {{ id: string }|null} rule
   * @param {boolean} [asId] - The value is known to be an identifier (an id path segment)
   */
  function linkOf(value, key, rule, asId = false) {
    if (!linkIds || value === "" || value === null) return undefined;
    if (typeof value === "number" ? !Number.isInteger(value) : typeof value !== "string") return undefined;
    if (!(asId || rule?.id === "id" || isIdentifierKey(key) || isUuid(value))) return undefined;
    const text = isUuid(value) ? value.toLowerCase() : String(value); // 5 and "5" are the same id
    if (!linkNumbers.has(text)) linkNumbers.set(text, linkNumbers.size + 1);
    return linkNumbers.get(text);
  }

  /**
   * An absolute URL with its structure kept, like the URLs of the examples themselves: the host, static path
   * segments and parameter names stay, dynamic segments and parameter values become markers, and marks apply.
   */
  function maskUrlStructure(text) {
    const tokens = urlTokens(text);
    if (!isAbsoluteUrl(tokens)) return null;
    let name = "";
    return tokens.map(({ raw, part }) => {
      if (!part) return raw;
      const { kind, text: value } = part;
      const id = rules.values[value];
      const marked = () => (id === "keep" ? raw : String(typeMarker(value, id)));
      switch (kind) {
        case "host": case "port": return id ? marked() : raw;
        case "path": {
          if (id) return marked();
          const kind = classifySegment(value);
          return kind ? String(replaceParam(value, "", "", undefined, kind === "id" || kind === "uuid")) : raw;
        }
        case "query-name": case "fragment-name": name = value; return id ? marked() : raw;
        case "query-value": case "fragment-value": return String(replaceParam(value, name, "", undefined));
        case "password": return String(typeMarker(value, id || "secret"));
        default: return marked(); // user name, plain fragment
      }
    }).join("");
  }

  /** A URL string masked for its structure, or by marked parts; null when neither applies. */
  function maskUrl(text) {
    if (urlStructure && text.includes("://")) {
      const structured = maskUrlStructure(text);
      if (structured !== null) return structured;
    }
    return maskUrlParts(text);
  }

  /**
   * A URL (or path) in which a marked part is replaced by its marker, with
   * every other part masked by type, so nothing unmarked stays readable;
   * parts kept by the user stay. Null unless a part is marked.
   */
  function maskUrlParts(text) {
    if (!hasValueRules) return null;
    const tokens = urlTokens(text);
    if (!tokens) return null;
    let marked = false;
    const masked = tokens.map(({ raw, part }) => {
      if (!part) return raw;
      const id = rules.values[part.text];
      if (id) marked = true;
      return id === "keep" ? raw : String(typeMarker(part.text, id));
    });
    return marked ? masked.join("") : null;
  }

  /** Marker for a JSON primitive under `key` at `path`. */
  function replace(value, key, path, fieldRules) {
    const rule = ruleFor(rules, fieldRules, path, key, value);
    if (rule) return typeMarker(value, rule.id, linkOf(value, key, rule));
    if (key && isSensitiveKey(key)) return typeMarker(value, "secret");
    // A code from a fixed set ("roleType": 3) says nothing about a person, and the API description lists it anyway
    if (isEnumInteger(key, value)) return value;
    return (typeof value === "string" && maskUrl(value)) || typeMarker(value, undefined, linkOf(value, key, null));
  }

  function walk(value, key, path, fieldRules) {
    if (Array.isArray(value)) {
      const nextPath = itemPath(path);
      if (!compactArrays) {
        return value.slice(0, MAX_ARRAY_ITEMS).map(item => walk(item, key, nextPath, fieldRules));
      }
      const result = [];
      const seen = new Set();
      for (const item of value) {
        const signature = structureOf(item);
        if (!seen.has(signature)) {
          seen.add(signature);
          result.push(walk(item, key, nextPath, fieldRules));
        }
      }
      return result;
    }

    if (value !== null && typeof value === "object") {
      const result = Object.create(null); // a "__proto__" key stays a plain key
      const keys = Object.keys(value);
      for (const k of keys) {
        const v = value[k];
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

  // ─── Params (query strings, form bodies) ──────────────────────

  /** Marker for a param text: "10" counts as <int>, "true" as <bool>; "keep" keeps the text. */
  function replaceParam(text, name, path, fieldRules, asId = false) {
    const rule = ruleFor(rules, fieldRules, path, name, text);
    const typed = typedParamValue(text);
    if (rule) return rule.id === "keep" ? text : typeMarker(typed, rule.id, linkOf(typed, name, rule, asId));
    if (isSensitiveKey(name)) return typeMarker(text, "secret");
    if (isEnumInteger(name, typed) && String(typed) === text) return text;
    return maskUrl(text) || typeMarker(typed, undefined, linkOf(typed, name, null, asId));
  }

  function anonymizeParamValue(value, name, path, fieldRules) {
    if (Array.isArray(value)) {
      return value.map(item => anonymizeParamValue(item, name, itemPath(path), fieldRules));
    }
    if (typeof value === "object") {
      const urlPath = childPath(path, "url");
      const urlRule = ruleFor(rules, fieldRules, urlPath, "url");
      return {
        url: urlRule ? typeMarker(value.url, urlRule.id) : anonymizeUrl(value.url),
        query: anonymizeParams(value.query, fieldRules, childPath(path, "query"))
      };
    }
    return replaceParam(value, name, path, fieldRules);
  }

  /**
   * @param {import("./form-params.js").Params} params
   * @param {Object<string, string>|undefined} fieldRules
   */
  function anonymizeParams(params, fieldRules, path = "") {
    const result = Object.create(null);
    for (const [name, value] of Object.entries(params)) {
      result[name] = anonymizeParamValue(value, name, childPath(path, name), fieldRules);
    }
    return result;
  }

  // ─── URLs ─────────────────────────────────────────────────────

  /** Scheme, host and port of a parsed URL; a marked host is replaced, a kept one needs no change. */
  function maskedOrigin(url) {
    const hostId = hasValueRules ? rules.values[url.hostname] : undefined;
    return hostId && hostId !== "keep"
      ? `${url.protocol}//${typeMarker(url.hostname, hostId)}${url.port ? `:${url.port}` : ""}`
      : url.origin;
  }

  /**
   * Origin and path of an absolute or root-relative URL, with dynamic path
   * segments replaced: "https://api.example.com/users/<int>". The query is
   * left out; examples hold it as structured params.
   */
  function anonymizeUrl(urlString) {
    let url;
    try { url = new URL(urlString, "http://relative.invalid"); } catch { return typeMarker(urlString); }
    const origin = url.origin === "http://relative.invalid" ? "" : maskedOrigin(url);

    const path = url.pathname.split("/").map(segment => {
      const decoded = decodeSegment(segment);
      const marked = hasValueRules && rules.values[decoded] !== undefined;
      const kind = classifySegment(decoded);
      return kind || marked ? replaceParam(decoded, "", "", undefined, kind === "id" || kind === "uuid") : segment;
    }).join("/");

    return origin + path;
  }

  // ─── Public API ───────────────────────────────────────────────

  /**
   * Anonymize a parsed JSON body with the endpoint's field rules for that body kind.
   *
   * @param {*} body
   * @param {{ endpointKey?: string, where?: import("./sensitive-categories.js").BodyKind }} [context]
   */
  function anonymizeBody(body, { endpointKey, where } = {}) {
    const fieldRules = where && endpointKey ? fieldRulesFor(rules, where, endpointKey) : undefined;
    return walk(body, "", "", fieldRules);
  }

  /** Anonymize structured params (query or form) with the endpoint's field rules for that kind. */
  function anonymizeParamsOf(params, { endpointKey, where } = {}) {
    const fieldRules = where && endpointKey ? fieldRulesFor(rules, where, endpointKey) : undefined;
    return anonymizeParams(params, fieldRules);
  }

  /** Anonymize one JSON value as if it were stored under `key` (no field rules). */
  function anonymizeValue(value, key = "") {
    return walk(value, key, "", undefined);
  }

  /** Anonymize one param text as if it were sent under `name` (no field rules). */
  function anonymizeParamText(text, name = "") {
    return replaceParam(text, name, name, undefined);
  }

  /** An endpoint path template; a segment marked as an exact value is replaced. */
  function anonymizePath(path) {
    if (!hasValueRules) return path;
    return path.split("/").map(segment => {
      const decoded = decodeSegment(segment);
      return rules.values[decoded] === undefined ? segment : replaceParam(decoded, "", "", undefined);
    }).join("/");
  }

  /** A server origin from the servers list. */
  function anonymizeServer(origin) {
    try { return maskedOrigin(new URL(origin)); } catch { return origin; }
  }

  return {
    anonymizeBody, anonymizeParams: anonymizeParamsOf, anonymizeValue, anonymizeParamText, anonymizeUrl,
    anonymizePath, anonymizeServer
  };
}

function decodeSegment(segment) {
  try { return decodeURIComponent(segment); } catch { return segment; }
}

/** "<str:5>", then "<str:5> #2", … when several data keys share a marker. */
function uniqueKey(target, marker) {
  if (!(marker in target)) return marker;
  let n = 2;
  while (`${marker} #${n}` in target) n++;
  return `${marker} #${n}`;
}

// ─── Snapshots ───────────────────────────────────────────────────

function headerValue(headers, name) {
  return (headers || []).find(h => h.name.toLowerCase() === name)?.value;
}

/**
 * Parsed response: `{ json }`, `{ text, contentType }` for other content
 * (pages), or null for an empty body.
 */
function parseResponse(snapshot) {
  const body = snapshot.responseBody;
  if (body === null || body === undefined || body.trim() === "") return null;
  try { return { json: JSON.parse(body) }; } catch { /* not JSON */ }
  return { text: body, contentType: headerValue(snapshot.responseHeaders, "content-type") || null };
}

/** Absolute target of a redirect response, or null. */
function redirectTarget(snapshot) {
  const location = headerValue(snapshot.responseHeaders, "location");
  if (!location) return null;
  try { return new URL(location, snapshot.url).href; } catch { return null; }
}

/**
 * Snapshots that become examples: per endpoint (sorted by key) and status
 * code, the most recent snapshot, preferring one with a response body.
 *
 * @param {Map<string, object>} endpoints
 * @returns {Array<{ endpointKey: string, endpoint: object, status: number, snapshot: object, response: object|null }>}
 */
function exampleSnapshots(endpoints) {
  const result = [];
  const entries = [...endpoints].sort(([a], [b]) => a.localeCompare(b));

  for (const [endpointKey, endpoint] of entries) {
    const byStatus = new Map();
    for (const snapshot of endpoint.snapshots) {
      const response = parseResponse(snapshot);
      // An empty body never replaces one with content (getContent may still be pending)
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

const hasParams = (params) => Object.keys(params).length > 0;

/**
 * Build the masked examples document from captured endpoints.
 *
 * @param {Map<string, object>} endpoints - Map of "METHOD path" → endpoint data (with `snapshots`)
 * @param {object} [options] - Passed to `createAnonymizer`
 * @returns {object} Masked examples document
 */
export function buildMaskedExamples(endpoints, options = {}) {
  const { anonymizeBody, anonymizeParams, anonymizeUrl, anonymizePath, anonymizeServer } = createAnonymizer(options);

  const examples = exampleSnapshots(endpoints).map(({ endpointKey, endpoint, status, snapshot, response }) => {
    const example = {
      method: endpoint.method.toUpperCase(),
      path: anonymizePath(endpoint.path),
      url: anonymizeUrl(snapshot.url),
      status
    };

    const query = urlParams(snapshot.url);
    if (hasParams(query)) example.query = anonymizeParams(query, { endpointKey, where: "query" });

    const request = parseRequestBody(snapshot);
    const requestContext = { endpointKey, where: "request" };
    if (request.json !== undefined) example.requestBody = anonymizeBody(request.json, requestContext);
    if (request.form !== undefined) example.requestForm = anonymizeParams(request.form, requestContext);

    const target = redirectTarget(snapshot);
    if (target) {
      example.redirect = { url: anonymizeUrl(target) };
      const targetQuery = urlParams(target);
      if (hasParams(targetQuery)) example.redirect.query = anonymizeParams(targetQuery);
    }

    if (response === null) {
      example.responseBody = null;
    } else if ("json" in response) {
      example.responseBody = anonymizeBody(response.json, { endpointKey, where: "response" });
    } else {
      example.responseContentType = response.contentType;
      example.responseBody = typeMarker(response.text);
    }
    return example;
  });

  return {
    generator: "Jnator masked examples",
    note: "Values replaced by type markers: <str:N> is text of N characters, <int>, <float>, <bool>, and for standard formats <uuid>, <email>, <date>, <datetime>, <ipv4>, <ipv6>, <jwt>, <base64:N>. "
      + (options.linkIds === false ? ""
        : "A #n after the type (<uuid#1>, <int#2>) numbers one distinct identifier: equal ids share a number within this file. ")
      + (options.compactArrays
        ? "JSON arrays contain the first example of each distinct structure (keys and types), including nested arrays; value variations, counts and repetitions are not preserved."
        : "JSON arrays contain only their first 3 items."),
    arrayMode: options.compactArrays ? "unique-structures" : "first-3-items",
    servers: [...new Set(serversOf(endpoints).map(anonymizeServer))],
    examples
  };
}

/**
 * The original requests and responses behind `buildMaskedExamples`, for
 * reference. Same snapshots in the same order, so entry i matches masked
 * example i. Nothing is redacted: URL, query, request and response headers
 * and bodies as captured, including credentials (Authorization, cookies,
 * passwords, tokens).
 *
 * @param {Map<string, object>} endpoints
 * @returns {object} Originals document
 */
export function buildOriginals(endpoints) {
  const examples = exampleSnapshots(endpoints).map(({ endpoint, status, snapshot, response }) => {
    const original = {
      method: endpoint.method.toUpperCase(),
      path: endpoint.path,
      url: snapshot.url,
      status,
      capturedAt: new Date(snapshot.timestamp).toISOString()
    };

    const query = urlParams(snapshot.url);
    if (hasParams(query)) original.query = query;
    original.requestHeaders = snapshot.headers || [];

    const request = parseRequestBody(snapshot);
    if (request.json !== undefined) original.requestBody = request.json;
    else if (request.form !== undefined) original.requestForm = request.form;
    else if (snapshot.body) original.requestText = snapshot.body;

    original.responseHeaders = snapshot.responseHeaders || [];
    const target = redirectTarget(snapshot);
    if (target) original.redirect = target;

    if (response === null) {
      original.responseBody = null;
    } else if ("json" in response) {
      original.responseBody = response.json;
    } else {
      original.responseContentType = response.contentType;
      original.responseBody = response.text;
    }
    return original;
  });

  return {
    generator: "Jnator original requests and responses",
    note: "NOT anonymized: real data, including passwords, tokens and cookies, for your own reference. Do not share.",
    servers: serversOf(endpoints),
    examples
  };
}

/**
 * Parsed request body: `{ json }`, `{ form }` (structured params) for
 * form-urlencoded, or `{}`.
 * @param {{ body: string|null, headers?: Array<{name: string, value: string}> }} snapshot
 */
export function parseRequestBody(snapshot) {
  if (!snapshot.body) return {};

  const contentType = headerValue(snapshot.headers, "content-type")?.toLowerCase() || "";
  if (contentType.includes("application/x-www-form-urlencoded")) {
    return { form: parseParams(snapshot.body) };
  }
  try { return { json: JSON.parse(snapshot.body) }; } catch { return {}; }
}
