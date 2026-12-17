/**
 * Public Traffic
 *
 * Domains and requests that carry nothing of the user: fonts, CDNs, analytics, support widgets,
 * CORS preflights and static files fetched without credentials. They only add noise to the
 * lists, the reviews and the exports, so the panel hides them by default.
 *
 * Only well-known public infrastructure is listed, and only by what it is, not by who uses it.
 * Everything else, a school's own website included, stays visible until the user hides it.
 */

/** [kind, domains]: a host matches a domain itself or as a subdomain of it. */
const PUBLIC_DOMAINS = [
  ["fonts and CDNs", [
    "fonts.googleapis.com", "gstatic.com", "use.typekit.net", "p.typekit.net", "use.fontawesome.com", "kit.fontawesome.com",
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com", "code.jquery.com",
    "maxcdn.bootstrapcdn.com", "stackpath.bootstrapcdn.com"
  ]],
  ["analytics and monitoring", [
    "google-analytics.com", "analytics.google.com", "googletagmanager.com", "doubleclick.net", "googleadservices.com",
    "googlesyndication.com", "connect.facebook.net", "hotjar.com", "clarity.ms", "segment.io", "segment.com",
    "mixpanel.com", "amplitude.com", "sentry.io", "sentry-cdn.com", "datadoghq.com", "datadoghq.eu",
    "datadoghq-browser-agent.com", "newrelic.com", "nr-data.net", "bugsnag.com", "fullstory.com", "logrocket.com",
    "plausible.io", "matomo.cloud",
    // Pusher's client telemetry only; the channels and the auth endpoint of an app are its own traffic
    "stats.pusher.com"
  ]],
  ["support and chat widgets", [
    "zdassets.com", "zendesk.com", "intercom.io", "intercomcdn.com", "crisp.chat", "tawk.to", "hs-scripts.com",
    "hubspot.com", "freshchat.com", "drift.com"
  ]],
  ["security checks", ["challenges.cloudflare.com", "hcaptcha.com", "cloudflareinsights.com"]]
];

/**
 * Which kind of public infrastructure a server is, if it is.
 * @param {string} baseUrl - A server origin ("https://fonts.googleapis.com") or a host
 * @returns {string|null} "fonts and CDNs", "analytics and monitoring", "support and chat widgets", "security checks"
 */
export function publicDomainKind(baseUrl) {
  let host;
  try {
    host = new URL(/^[a-z][a-z0-9+.-]*:/i.test(baseUrl) ? baseUrl : `https://${baseUrl}`).hostname.toLowerCase();
  } catch {
    return null;
  }
  for (const [kind, domains] of PUBLIC_DOMAINS) {
    if (domains.some(domain => host === domain || host.endsWith(`.${domain}`))) return kind;
  }
  return null;
}

const STATIC_FILE = /\.(?:css|js|mjs|map|woff2?|ttf|otf|eot|ico|svg|png|jpe?g|gif|webp|avif|bmp|mp3|mp4|webm|ogg|wav|wasm)$/i;
const STATIC_PATH = /^\/(?:\.well-known\/|manifest\.json$|robots\.txt$|sitemap\.xml$|favicon\.ico$)/i;
const STATIC_TYPE = /^(?:image|font|audio|video)\/|^text\/css|javascript|ecmascript|^application\/(?:x-)?font|^application\/(?:manifest\+json|wasm)/i;
/** A request that proves who asks: not public, even for a file. */
const CREDENTIAL_HEADERS = new Set(["authorization", "proxy-authorization", "x-api-key", "x-auth-token"]);
/** A link that is valid for its bearer only: a signed or expiring URL. */
const SIGNED_PARAMS = /^(?:signature|sig|token|access_token|key-pair-id|expires|x-amz-signature|x-goog-signature)$/i;

const headerValue = (headers, name) => headers?.find(h => h.name.toLowerCase() === name)?.value || "";

/**
 * A request to a public resource: a CORS preflight (it asks permission and carries no data), or a static
 * file, an icon, a manifest or a well-known document fetched without credentials and without a signed link.
 * @param {{ url: string, method?: string, headers?: Array<{name: string, value: string}>, responseHeaders?: Array<{name: string, value: string}> }} snapshot
 */
export function isPublicSnapshot(snapshot) {
  const method = (snapshot.method || "").toUpperCase();
  if (method === "OPTIONS") return true;
  if (method !== "GET" && method !== "HEAD") return false;
  if (snapshot.headers?.some(h => CREDENTIAL_HEADERS.has(h.name.toLowerCase()))) return false;

  let url;
  try { url = new URL(snapshot.url); } catch { return false; }
  for (const name of url.searchParams.keys()) if (SIGNED_PARAMS.test(name)) return false;

  return STATIC_FILE.test(url.pathname) || STATIC_PATH.test(url.pathname)
    || STATIC_TYPE.test(headerValue(snapshot.responseHeaders, "content-type"));
}

/**
 * An endpoint is public when every request it was seen with is: one private request keeps it visible.
 * @param {{ snapshots?: object[] }} endpoint
 */
export function isPublicEndpoint(endpoint) {
  return !!endpoint.snapshots?.length && endpoint.snapshots.every(isPublicSnapshot);
}
