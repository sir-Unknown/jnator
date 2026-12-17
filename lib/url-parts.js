/**
 * URL Parts
 *
 * Splits a URL or URI string into literal separators and parts that can be
 * marked on their own: user info, host, port, path segments, query and
 * fragment names and values. Only strings that clearly look like a URL are
 * split; anything else (including text such as "Note: see below") is not.
 */

const MAX_URL_LENGTH = 8192; // signed URLs can be long
const SCHEME = /^([a-zA-Z][a-zA-Z0-9+.-]*):/;
/** Schemes without "//" whose remainder is personal data or an identifier. */
const OPAQUE_SCHEMES = new Set(["mailto", "tel", "sms", "urn"]);

export const PART_LABELS = {
  user: "user name",
  password: "password",
  host: "host",
  port: "port",
  path: "path segment",
  "query-name": "query parameter name",
  "query-value": "query parameter value",
  fragment: "fragment",
  "fragment-name": "fragment parameter name",
  "fragment-value": "fragment parameter value",
  opaque: "address"
};

function decode(text) {
  try { return decodeURIComponent(text); } catch { return text; }
}

/**
 * @typedef {object} UrlToken
 * @property {string} raw - The text exactly as written
 * @property {{ kind: string, text: string }} [part] - Present for markable parts; `text` is percent-decoded
 */

/**
 * Joining every token's `raw` gives back `text`.
 *
 * @param {string} text
 * @returns {UrlToken[]|null} null when `text` does not look like a URL
 */
export function urlTokens(text) {
  if (typeof text !== "string" || text.length < 2 || text.length > MAX_URL_LENGTH || /\s/.test(text)) return null;

  const tokens = [];
  const literal = raw => { if (raw) tokens.push({ raw }); };
  const part = (kind, raw) => { if (raw) tokens.push({ raw, part: { kind, text: decode(raw) } }); };
  const pairs = (source, prefix) => {
    source.split("&").forEach((pair, i) => {
      if (i > 0) literal("&");
      const equals = pair.indexOf("=");
      if (equals < 0) {
        part(`${prefix}-name`, pair);
      } else {
        part(`${prefix}-name`, pair.slice(0, equals));
        literal("=");
        part(`${prefix}-value`, pair.slice(equals + 1));
      }
    });
  };

  let rest;
  let authority = false;
  let opaque = false;
  const scheme = SCHEME.exec(text);
  if (scheme && text.startsWith("//", scheme[0].length)) {
    literal(`${scheme[1]}://`);
    rest = text.slice(scheme[0].length + 2);
    authority = true;
  } else if (scheme && OPAQUE_SCHEMES.has(scheme[1].toLowerCase())) {
    literal(scheme[0]);
    rest = text.slice(scheme[0].length);
    opaque = true;
  } else if (text.startsWith("//")) {
    literal("//");
    rest = text.slice(2);
    authority = true;
  } else if (text.startsWith("/")) {
    rest = text;
  } else {
    return null;
  }

  if (authority) {
    const end = rest.search(/[/?#]/);
    const source = end < 0 ? rest : rest.slice(0, end);
    rest = end < 0 ? "" : rest.slice(end);
    const at = source.lastIndexOf("@");
    let hostPort = source;
    if (at >= 0) {
      const userInfo = source.slice(0, at);
      hostPort = source.slice(at + 1);
      const colon = userInfo.indexOf(":");
      if (colon >= 0) {
        part("user", userInfo.slice(0, colon));
        literal(":");
        part("password", userInfo.slice(colon + 1));
      } else {
        part("user", userInfo);
      }
      literal("@");
    }
    const port = /:(\d+)$/.exec(hostPort);
    part("host", port ? hostPort.slice(0, port.index) : hostPort);
    if (port) {
      literal(":");
      part("port", port[1]);
    }
  }

  const pathEnd = rest.search(/[?#]/);
  const path = pathEnd < 0 ? rest : rest.slice(0, pathEnd);
  rest = rest.slice(path.length);
  if (opaque) {
    part("opaque", path);
  } else {
    path.split("/").forEach((segment, i) => {
      if (i > 0) literal("/");
      part("path", segment);
    });
  }

  if (rest.startsWith("?")) {
    literal("?");
    const end = rest.indexOf("#");
    pairs(end < 0 ? rest.slice(1) : rest.slice(1, end), "query");
    rest = end < 0 ? "" : rest.slice(end);
  }
  if (rest.startsWith("#")) {
    literal("#");
    const fragment = rest.slice(1);
    if (fragment.includes("=")) pairs(fragment, "fragment");
    else part("fragment", fragment);
  }
  return tokens;
}

/** Whether the tokens are of a URL with "scheme://", as opposed to a path, "//host" or "mailto:". */
export function isAbsoluteUrl(tokens) {
  return !!tokens && tokens.length > 0 && !tokens[0].part && tokens[0].raw.endsWith("://") && tokens[0].raw.length > 3;
}

/**
 * The markable parts of a URL string, in order.
 *
 * @returns {Array<{ kind: string, text: string, raw: string }>} Empty when `text` is not a URL
 */
export function urlParts(text) {
  return (urlTokens(text) || []).filter(token => token.part)
    .map(({ raw, part }) => ({ kind: part.kind, text: part.text, raw }));
}
