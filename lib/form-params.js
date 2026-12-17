/**
 * Form Params
 *
 * Query strings and form-urlencoded bodies as structured params. A value that
 * is itself a URL with a query string, such as OAuth's
 * `ReturnUrl=/connect/authorize/callback?client_id=…&redirect_uri=…`, is
 * expanded to `{ url, query }`, recursively. A repeated name becomes an array.
 */

const RELATIVE_BASE = "http://relative.invalid";

/**
 * @typedef {string | { url: string, query: Params } | Array<string | { url: string, query: Params }>} ParamValue
 * @typedef {Object<string, ParamValue>} Params
 */

/**
 * @param {string} text - Query string (with or without "?") or form body
 * @returns {Params} Object without prototype
 */
export function parseParams(text) {
  const params = Object.create(null);
  for (const [name, raw] of new URLSearchParams(text)) {
    const value = expandUrl(raw);
    if (name in params) {
      params[name] = [].concat(params[name], value);
    } else {
      params[name] = value;
    }
  }
  return params;
}

/**
 * The fields of a form body as they are on the wire: text, or a list of texts for a repeated name.
 * Unlike `parseParams`, a value that looks like a URL is not expanded.
 * @param {string} text - A form-urlencoded body
 * @returns {Object<string, string | string[]>}
 */
export function parseFormFields(text) {
  const fields = Object.create(null);
  for (const [name, value] of new URLSearchParams(text)) {
    fields[name] = name in fields ? [].concat(fields[name], value) : value;
  }
  return fields;
}

/** Params of a URL's query string. */
export function urlParams(urlString) {
  try {
    return parseParams(new URL(urlString).search);
  } catch {
    return Object.create(null);
  }
}

/** `{ url, query }` for an absolute or root-relative URL with a query string, else the value. */
export function expandUrl(value) {
  if (!value.includes("?") || !/^(https?:\/\/|\/)/.test(value)) return value;

  let url;
  try { url = new URL(value, RELATIVE_BASE); } catch { return value; }
  const origin = url.origin === RELATIVE_BASE ? "" : url.origin;
  return { url: origin + url.pathname, query: parseParams(url.search) };
}

/**
 * The value a param text stands for, for type markers: "10" → 10,
 * "1.5" → 1.5, "true" → true, other text unchanged.
 */
export function typedParamValue(text) {
  if (/^-?\d+$/.test(text)) return Number(text);
  if (/^-?\d+\.\d+$/.test(text)) return Number(text);
  if (text === "true" || text === "false") return text === "true";
  return text;
}
