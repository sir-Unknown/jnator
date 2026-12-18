/**
 * Jnator — Panel Controller v1.0
 * 
 * Features:
 * - Edit & Resend: modify captured requests and replay them, see live response
 * - Smart search: matches against sample URLs, normalized paths, and domains
 * - Domain filtering: hide/restore entire server groups
 * - Color flags: tag endpoints with colors and filter by them
 */

import { normalizePath, extractBaseUrl, parseQueryParams } from "./lib/normalizer.js";
import { inferSchema, mergeSchemas, detectStringFormat } from "./lib/schema-inference.js";
import { shouldCapture, sanitizeHeaders, detectAuth, detectQueryAuth } from "./lib/security-filters.js";
import { generateSpec, validateSpec } from "./lib/openapi-generator.js";
import { buildMaskedExamples, buildOriginals, createAnonymizer, parseRequestBody } from "./lib/masked-examples.js";
import { urlParams, typedParamValue, parseFormFields } from "./lib/form-params.js";
import { graphqlOperation } from "./lib/graphql.js";
import { FORM_MEDIA, JSON_MEDIA, baseMediaType, describedResponseMedia } from "./lib/media-types.js";
import { findValueMatches, forEachValue, markableBodies, MIN_VALUE_QUERY } from "./lib/value-search.js";
import { urlTokens, urlParts, isAbsoluteUrl, PART_LABELS } from "./lib/url-parts.js";
import { summarizePrivacy, overviewValues } from "./lib/privacy-overview.js";
import { collectValues, groupValues, rankValues, paginate } from "./lib/value-inventory.js";
import { collectDateFields } from "./lib/date-keys.js";
import { publicDomainKind, isPublicEndpoint } from "./lib/public-traffic.js";
import { summarizeAll } from "./lib/global-overview.js";
import { importKind, importProblem, harEntriesFromOriginals } from "./lib/import-originals.js";
import {
  BODY_KINDS, categoriesFor, categoryById, addCategory, childPath, itemPath, emptyRules, mergeRules, ruleFor,
  fieldRulesFor, setFieldRule, deleteFieldRule, setKeyRule, deleteKeyRule, typeMarker, annotateSchema,
  valueKey, setValueRule, deleteValueRule, exportableRules, hasExportableRules, categoryColor, keyDecision
} from "./lib/sensitive-categories.js";

// DevTools can use a different appearance from the inspected page or the OS.
const panels = globalThis.chrome?.devtools?.panels;
function applyPanelTheme(theme) {
  document.documentElement.style.colorScheme = theme === "dark" ? "dark" : "light";
}
if (panels?.themeName) applyPanelTheme(panels.themeName);
panels?.setThemeChangeHandler?.(applyPanelTheme);

// ═══════════════════════════════════════════════════════════════════
// State
// ═══════════════════════════════════════════════════════════════════

const state = {
  /** @type {Map<string, EndpointGroup>} */
  endpoints: new Map(),

  /** @type {Map<string, number>} baseUrl → request count */
  servers: new Map(),

  /** @type {object} */
  securitySchemes: {},

  requestCount: 0,
  capturing: true,
  selectedKey: null,
  detailTab: "overview",

  activeFilters: new Set(["get", "post", "put", "patch", "delete", "options", "head"]),
  textFilter: "",

  /** The search text the value matches (valueMatches, valueMatchKeys) were computed for */
  valueMatchQuery: "",

  /** @type {Set<string>} hidden server base URLs */
  hiddenServers: new Set(),

  /** Public domains and requests (fonts, CDNs, analytics, preflights, static files) are hidden unless this is off */
  hidePublic: true,
  /** @type {Set<string>} servers the user chose to show although a public rule would hide them */
  shownServers: new Set(),

  /** Whether request log section is expanded */
  logExpanded: false,
  /** @type {Set<number>} expanded log row indices */
  logExpandedRows: new Set(),

  /** Selective export mode */
  selectMode: false,
  /** @type {Set<string>} selected endpoint keys for export */
  selectedForExport: new Set(),

  /** @type {Set<string>} collapsed server groups (by baseUrl) */
  collapsedServers: new Set(),

  /** @type {Map<string, string>} endpoint key → flag color id */
  endpointFlags: new Map(),

  /** @type {Set<string>} active flag color filters (empty = show all) */
  activeFlagFilter: new Set(),

  /** Sensitive field categories set by clicking values; in memory only, like all panel state */
  sensitiveRules: emptyRules(),

  /** @type {import("./lib/value-search.js").ValueMatch[]} fields whose value contains the search text */
  valueMatches: [],
  /** @type {Set<string>} endpoint keys with a value match */
  valueMatchKeys: new Set()
};

// Available flag colors
const FLAG_COLORS = [
  { id: "red",    hex: "#ff4d4f", label: "Red" },
  { id: "orange", hex: "#fa8c16", label: "Orange" },
  { id: "yellow", hex: "#fadb14", label: "Yellow" },
  { id: "green",  hex: "#52c41a", label: "Green" },
  { id: "blue",   hex: "#1890ff", label: "Blue" },
  { id: "purple", hex: "#722ed1", label: "Purple" },
];

/** Headers considered sensitive — masked by default with a reveal toggle */
const SENSITIVE_HEADER_NAMES = new Set([
  "authorization", "cookie", "set-cookie", "x-api-key",
  "x-auth-token", "x-csrf-token", "x-xsrf-token", "requestverificationtoken", "proxy-authorization"
]);

/**
 * Stored raw request snapshot for replay.
 * @typedef {object} RequestSnapshot
 * @property {string} url - Full URL
 * @property {string} method - HTTP method
 * @property {Array<{name:string, value:string}>} headers - Raw headers
 * @property {string|null} body - Raw body text
 */

// ═══════════════════════════════════════════════════════════════════
// Network Capture
// ═══════════════════════════════════════════════════════════════════

/** Identity of a HAR entry, to skip entries seen both live and in the getHAR import. */
const harEntryId = (e) => `${e.startedDateTime} ${e.request?.method} ${e.request?.url}`;

/** Live entries that arrived before the getHAR import finished; null afterwards. */
let liveBeforeImport = new Set();

chrome.devtools.network.onRequestFinished.addListener((harEntry) => {
  liveBeforeImport?.add(harEntryId(harEntry));
  if (!state.capturing) return;
  if (!shouldCapture(harEntry)) return;

  state.requestCount++;
  processEntry(harEntry, Date.now());
  updateStats();
  renderEndpointList();
  scheduleValueSearch();
});

// Requests DevTools recorded before this panel loaded (the Network panel's
// list since DevTools opened). Their entries carry getContent like live ones.
chrome.devtools.network.getHAR((harLog) => {
  let imported = 0;
  if (state.capturing) {
    for (const harEntry of harLog?.entries || []) {
      if (liveBeforeImport.has(harEntryId(harEntry)) || !shouldCapture(harEntry)) continue;
      state.requestCount++;
      processEntry(harEntry, Date.parse(harEntry.startedDateTime) || Date.now());
      imported++;
    }
  }
  liveBeforeImport = null;

  if (imported > 0) {
    updateStats();
    renderEndpointList();
    scheduleValueSearch();
    showToast(`Imported ${imported} earlier request${imported === 1 ? "" : "s"}`);
  }
});

function processEntry(harEntry, timestamp) {
  const req = harEntry.request;
  const res = harEntry.response;

  let url;
  try { url = new URL(req.url); } catch { return; }

  const method = req.method.toLowerCase();
  const baseUrl = extractBaseUrl(req.url);

  state.servers.set(baseUrl, (state.servers.get(baseUrl) || 0) + 1);

  const { normalized, params: pathParams } = normalizePath(url.pathname);
  // A GraphQL API serves every operation on one URL; each operation is its own endpoint, "/graphql#GetPupils"
  const operation = method === "post" ? graphqlOperation(req.postData?.text) : null;
  const path = operation ? `${normalized}#${operation.name}` : normalized;
  const key = `${method} ${path}`;

  const queryParams = parseQueryParams(req.queryString);

  const authHeader = detectAuth(req.headers);
  const authQuery = detectQueryAuth(req.queryString);
  const auth = authHeader || authQuery;

  if (auth) {
    const schemeName = auth.scheme || auth.name || "apiKey";
    if (!state.securitySchemes[schemeName]) {
      state.securitySchemes[schemeName] = auth;
    }
  }

  if (!state.endpoints.has(key)) {
    state.endpoints.set(key, {
      path,
      operation,
      method,
      baseUrl,
      pathParams,
      queryParams: [],
      requestSchema: null,
      requestMediaType: null,
      responses: {},
      authScheme: auth ? { [auth.scheme || auth.name || "apiKey"]: auth } : null,
      hitCount: 0,
      sampleUrls: [],
      /** @type {RequestSnapshot[]} Store last 5 raw snapshots for replay */
      snapshots: []
    });
  }

  const endpoint = state.endpoints.get(key);
  endpoint.hitCount++;

  // Store sample URLs (up to 5)
  if (endpoint.sampleUrls.length < 5 && !endpoint.sampleUrls.includes(req.url)) {
    endpoint.sampleUrls.push(req.url);
  }

  // Store raw snapshot for replay (keep last 20)
  const snapshot = {
    url: req.url,
    method: req.method,
    headers: req.headers || [],
    body: req.postData?.text || null,
    responseStatus: res.status,
    responseHeaders: res.headers || [],
    responseBody: null, // filled async below
    responseSize: res.content?.size || 0,
    timestamp
  };
  endpoint.snapshots.push(snapshot);
  if (endpoint.snapshots.length > 20) endpoint.snapshots.shift();

  // Capture response body into snapshot (async)
  // Also used for schema inference below — single call to getContent

  // Merge query params
  for (const qp of queryParams) {
    if (!endpoint.queryParams.find(p => p.name === qp.name)) {
      endpoint.queryParams.push(qp);
    }
  }

  // Infer request body schema: JSON, or a form's fields. An endpoint keeps the first kind it sees.
  if (req.postData?.text) {
    const sent = baseMediaType(req.postData.mimeType || req.headers?.find(h => h.name.toLowerCase() === "content-type")?.value);
    const mediaType = sent === FORM_MEDIA ? FORM_MEDIA : JSON_MEDIA;
    if (!endpoint.requestMediaType || endpoint.requestMediaType === mediaType) {
      try {
        const schema = inferSchema(mediaType === FORM_MEDIA ? parseFormFields(req.postData.text) : JSON.parse(req.postData.text));
        endpoint.requestSchema = endpoint.requestSchema
          ? mergeSchemas(endpoint.requestSchema, schema)
          : schema;
        endpoint.requestMediaType = mediaType;
      } catch { /* neither JSON nor a form */ }
    }
  }

  // Response schema + snapshot body (single async getContent call)
  const status = String(res.status);
  if (!endpoint.responses[status]) {
    endpoint.responses[status] = { schema: null, count: 0 };
  }
  endpoint.responses[status].count++;
  endpoint.responses[status].mediaType ||= describedResponseMedia(
    res.content?.mimeType || res.headers?.find(h => h.name.toLowerCase() === "content-type")?.value, res.status);

  harEntry.getContent?.((content) => {
    if (!content) return;

    // Store in snapshot for replay reference
    snapshot.responseBody = content;

    try {
      const schema = inferSchema(JSON.parse(content));
      const respData = endpoint.responses[status];
      respData.schema = respData.schema
        ? mergeSchemas(respData.schema, schema)
        : schema;
    } catch { /* non-JSON */ }

    // Re-render detail if this endpoint is selected (for log + schema updates)
    if (state.selectedKey === key) renderDetail(key);
    scheduleValueSearch();
  });
}

// ═══════════════════════════════════════════════════════════════════
// DOM References
// ═══════════════════════════════════════════════════════════════════

const $ = (id) => document.getElementById(id);

const $list = $("endpointList");
const $detail = $("detailPanel");
const $filter = $("filterInput");
const $statReq = $("statRequests");
const $statEnd = $("statEndpoints");
const $statSrv = $("statServers");
const $statusDot = $("statusDot");
const $statusText = $("statusText");
const $hiddenBar = $("hiddenServersBar");

// ═══════════════════════════════════════════════════════════════════
// Layout: resizable, collapsible endpoint list
// ═══════════════════════════════════════════════════════════════════
// Drag the splitter (or use ←/→ when it has focus) to share the width
// between the list and the details; the button or a double-click collapses
// the list. Like all panel state, the layout is not saved.

const $main = document.querySelector(".main");
const $splitter = $("listSplitter");
const $listToggle = $("listToggle");
const LIST_MIN_WIDTH = 180;
const DETAIL_MIN_WIDTH = 320;
const RESIZE_STEP = 20;

function setListWidth(px) {
  const max = Math.max(LIST_MIN_WIDTH, $main.clientWidth - $splitter.offsetWidth - DETAIL_MIN_WIDTH);
  const width = Math.round(Math.min(Math.max(px, LIST_MIN_WIDTH), max));
  $list.style.width = `${width}px`;
  $splitter.setAttribute("aria-valuenow", String(width));
}

function setListCollapsed(collapsed) {
  $main.classList.toggle("list-collapsed", collapsed);
  $listToggle.textContent = collapsed ? "▶" : "◀";
  $listToggle.title = collapsed ? "Show the endpoint list" : "Collapse the endpoint list";
  $listToggle.setAttribute("aria-expanded", String(!collapsed));
}

const isListCollapsed = () => $main.classList.contains("list-collapsed");

$listToggle.addEventListener("click", () => setListCollapsed(!isListCollapsed()));
$listToggle.addEventListener("pointerdown", (e) => e.stopPropagation()); // a click, not a drag
// No text selection from double-clicking or dragging the splitter
$splitter.addEventListener("mousedown", (e) => e.preventDefault());
$splitter.addEventListener("dblclick", (e) => {
  if (e.target !== $listToggle) setListCollapsed(!isListCollapsed());
});

$splitter.addEventListener("pointerdown", (e) => {
  if (e.button !== 0 || isListCollapsed()) return;
  e.preventDefault();
  const startX = e.clientX;
  const startWidth = $list.offsetWidth;
  $splitter.setPointerCapture(e.pointerId);
  $splitter.classList.add("dragging");
  document.body.classList.add("resizing");

  const onMove = (ev) => setListWidth(startWidth + ev.clientX - startX);
  const onEnd = () => {
    $splitter.removeEventListener("pointermove", onMove);
    $splitter.removeEventListener("pointerup", onEnd);
    $splitter.removeEventListener("pointercancel", onEnd);
    $splitter.classList.remove("dragging");
    document.body.classList.remove("resizing");
  };
  $splitter.addEventListener("pointermove", onMove);
  $splitter.addEventListener("pointerup", onEnd);
  $splitter.addEventListener("pointercancel", onEnd);
});

$splitter.addEventListener("keydown", (e) => {
  if (e.target !== $splitter) return;
  if (e.key === "Enter") {
    setListCollapsed(!isListCollapsed());
  } else if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && !isListCollapsed()) {
    setListWidth($list.offsetWidth + (e.key === "ArrowRight" ? RESIZE_STEP : -RESIZE_STEP));
  } else {
    return;
  }
  e.preventDefault();
});

// Keep the details at least DETAIL_MIN_WIDTH wide when DevTools gets narrower
window.addEventListener("resize", () => {
  if (!isListCollapsed()) setListWidth($list.offsetWidth);
});

// Composer
const $overlay = $("composerOverlay");
const $composerMethod = $("composerMethod");
const $composerUrl = $("composerUrl");
const $composerHeaders = $("composerHeaders");
const $composerBody = $("composerBody");
const $composerRespStatus = $("composerRespStatus");
const $composerRespPre = $("composerRespPre");
const $composerTime = $("composerTime");

// ═══════════════════════════════════════════════════════════════════
// Stats
// ═══════════════════════════════════════════════════════════════════

function updateStats() {
  const visible = [...visibleEndpoints().values()];
  $statReq.textContent = visible.reduce((sum, ep) => sum + ep.hitCount, 0);
  $statEnd.textContent = visible.length;
  $statSrv.textContent = new Set(visible.map(ep => ep.baseUrl)).size;
  renderHiddenServersBar(); // what is hidden changes with what is captured
}

// ═══════════════════════════════════════════════════════════════════
// Smart Search / Filtering
// ═══════════════════════════════════════════════════════════════════

/** The search text against one endpoint: its path, server and sample URLs, or a value in its bodies. */
function matchesSearch(key, ep) {
  const q = state.textFilter;
  if (!q) return true;
  const haystack = [ep.path, ep.baseUrl, ...ep.sampleUrls].join(" ").toLowerCase();
  return haystack.includes(q) || state.valueMatchKeys.has(key);
}

function getFilteredEndpoints() {
  const result = [];

  for (const [key, ep] of state.endpoints) {
    // Method filter
    if (!state.activeFilters.has(ep.method)) continue;

    // Hidden domains and public traffic
    if (hiddenReason(ep)) continue;

    // Flag color filter (multi-select: show endpoints matching ANY selected color)
    if (state.activeFlagFilter.size > 0) {
      const epFlag = state.endpointFlags.get(key);
      if (!epFlag || !state.activeFlagFilter.has(epFlag)) continue;
    }

    if (!matchesSearch(key, ep)) continue;

    result.push([key, ep]);
  }

  return result;
}

$filter.addEventListener("input", (e) => {
  state.textFilter = e.target.value.toLowerCase().trim();
  renderEndpointList();
  scheduleValueSearch();
  scheduleAllEndpointsSearch();
});

// ═══════════════════════════════════════════════════════════════════
// Value Search: find captured values and mark them all at once
// ═══════════════════════════════════════════════════════════════════

const $valueMatchBar = $("valueMatchBar");
const $markOverlay = $("markOverlay");
let _valueSearchTimer = null;

/** Search values shortly after typing or capturing stops; parsing bodies is not free. */
function scheduleValueSearch() {
  clearTimeout(_valueSearchTimer);
  _valueSearchTimer = setTimeout(runValueSearch, 200);
}

/** The endpoints that hold a value matching the search text are only known for the text they were searched with. */
function ensureValueMatches() {
  if (state.valueMatchQuery !== state.textFilter) runValueSearch({ follow: false });
}

function runValueSearch({ follow = true } = {}) {
  const q = state.textFilter;
  state.valueMatchQuery = q;
  state.valueMatches = q.length >= MIN_VALUE_QUERY ? findValueMatches(visibleEndpoints(), q) : [];
  const keys = new Set(state.valueMatches.map(m => m.endpointKey));
  const changed = keys.size !== state.valueMatchKeys.size || [...keys].some(k => !state.valueMatchKeys.has(k));
  state.valueMatchKeys = keys;
  if (changed) {
    renderEndpointList();
    if (follow) scheduleAllEndpointsSearch(); // endpoints that hold the value now match
  }
  renderValueMatchBar();
}

function renderValueMatchBar() {
  const matches = state.valueMatches;
  if (matches.length === 0) {
    $valueMatchBar.classList.remove("visible");
    $valueMatchBar.innerHTML = "";
    return;
  }
  const fields = matches.length === 1 ? "1 field" : `${matches.length} fields`;
  const endpoints = state.valueMatchKeys.size === 1 ? "1 endpoint" : `${state.valueMatchKeys.size} endpoints`;
  $valueMatchBar.innerHTML = `🏷 ${fields} in ${endpoints} hold a value containing “${escText(state.textFilter)}”
    <button class="btn btn-sm btn-primary" id="btnMarkMatches">Mark as sensitive…</button>`;
  $valueMatchBar.classList.add("visible");
}

$valueMatchBar.addEventListener("click", (e) => {
  if (e.target.closest("#btnMarkMatches")) openMarkDialog();
});

/** Category for one value by its format: email for an address, and so on; "" if unknown. */
function categoryOfValue(text) {
  switch (detectStringFormat(text)) {
    case "email": return "email";
    case "uri": return "url";
    case "date": return "birthdate";
    case "date-time": return "date";
    case "uuid": return "id";
  }
  return /^\d+$/.test(text) ? "id" : "";
}

/** Category to preselect: the one all matched values share, e.g. email when every match is an address. */
function suggestedCategory(matches) {
  const categories = new Set(matches.map(m => categoryOfValue(m.sample)));
  return categories.size === 1 ? [...categories][0] : "";
}

function openMarkDialog() {
  const matches = state.valueMatches;
  if (matches.length === 0) return;

  const q = state.textFilter;
  const suggested = suggestedCategory(matches);
  const highlight = (text) => {
    const shown = text.length > 90 ? `${text.slice(0, 90)}…` : text;
    const i = shown.toLowerCase().indexOf(q);
    if (i < 0) return escText(shown);
    return `${escText(shown.slice(0, i))}<mark class="search-hit">${escText(shown.slice(i, i + q.length))}</mark>${escText(shown.slice(i + q.length))}`;
  };

  let rows = "";
  matches.forEach((m, i) => {
    const rule = ruleFor(state.sensitiveRules, fieldRulesFor(state.sensitiveRules, m.where, m.endpointKey), m.path, m.key, m.sample);
    rows += `<tr>
      <td><input type="checkbox" class="mark-row" data-idx="${i}" checked></td>
      <td><span class="method-badge ${m.method}">${m.method.toUpperCase()}</span> ${escText(m.endpointPath)}</td>
      <td>${m.where}: ${escText(m.path || "(root)")}</td>
      <td class="mark-sample">${rule && rule.id !== "keep" ? concealedTextHtml(m.sample) : highlight(m.sample)}${m.count > 1 ? ` <span class="mark-count">×${m.count}</span>` : ""}</td>
      <td>${rule ? catChipHtml(rule.id) : ""}</td>
    </tr>`;
  });

  $markOverlay.innerHTML = `<div class="mark-dialog" role="dialog" aria-label="Mark values">
    <div class="mark-dialog-title">Mark values containing “${escText(q)}”</div>
    <div class="mark-dialog-controls">
      <span>Kind of data ${catSelectHtml("mark", suggested, "Choose…", 'id="markCategory"')}</span>
      <label class="mark-scope"><input type="checkbox" id="markKeyScope">
        Every field with the same name, on all endpoints</label>
    </div>
    <div class="mark-dialog-list">
      <table class="insp-header-table">
        <tr><th><input type="checkbox" id="markAll" checked title="Select all"></th><th>Endpoint</th><th>Field</th><th>Value</th><th>Marked as</th></tr>
        ${rows}
      </table>
    </div>
    <div class="mark-dialog-actions">
      <button class="btn" data-mark-action="cancel">Cancel</button>
      <button class="btn btn-primary" data-mark-action="apply">Mark selected</button>
    </div>
  </div>`;
  $markOverlay.classList.add("open");
}

function closeMarkDialog() {
  $markOverlay.classList.remove("open");
  $markOverlay.innerHTML = "";
}

function applyMarkDialog() {
  const category = $("markCategory").dataset.current;
  if (!category) {
    showToast("Choose a kind of data first");
    return;
  }
  const byKey = $("markKeyScope").checked;
  const rules = state.sensitiveRules;
  const selected = [...$markOverlay.querySelectorAll(".mark-row:checked")]
    .map(box => state.valueMatches[Number(box.dataset.idx)]);
  if (selected.length === 0) {
    showToast("No fields selected");
    return;
  }

  for (const m of selected) {
    if (byKey && m.key) {
      setKeyRule(rules, m.key, category);
      deleteFieldRule(rules, m.where, m.endpointKey, m.path); // a field rule would hide the key rule here
    } else {
      setFieldRule(rules, m.where, m.endpointKey, m.path, category);
    }
  }
  closeMarkDialog();
  sensitiveRulesChanged();
  showToast(`Marked ${selected.length} field${selected.length === 1 ? "" : "s"} as ${categoryById(state.sensitiveRules, category).label}`);
}

$markOverlay.addEventListener("click", (e) => {
  if (e.target === $markOverlay) return closeMarkDialog();
  if (e.target.id === "markAll") {
    $markOverlay.querySelectorAll(".mark-row").forEach(box => { box.checked = e.target.checked; });
    return;
  }
  const action = e.target.closest("[data-mark-action]")?.dataset.markAction;
  if (action === "cancel") closeMarkDialog();
  if (action === "apply") applyMarkDialog();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && $markOverlay.classList.contains("open")) closeMarkDialog();
});

$("methodFilters").addEventListener("click", (e) => {
  const chip = e.target.closest(".method-chip");
  if (!chip) return;
  const method = chip.dataset.method;
  chip.classList.toggle("active");
  if (state.activeFilters.has(method)) {
    state.activeFilters.delete(method);
  } else {
    state.activeFilters.add(method);
  }
  renderEndpointList();
});

// ═══════════════════════════════════════════════════════════════════
// Domain Hiding
// ═══════════════════════════════════════════════════════════════════

/** Why an endpoint is not shown: "domain" (hidden by the user), "public-domain", "public-request", or null. */
function hiddenReason(ep) {
  if (state.hiddenServers.has(ep.baseUrl)) return "domain";
  if (!state.hidePublic || state.shownServers.has(ep.baseUrl)) return null;
  if (publicDomainKind(ep.baseUrl)) return "public-domain";
  return isPublicEndpoint(ep) ? "public-request" : null;
}

/** What the views, reviews and exports work on: the endpoints that are not hidden. */
function visibleEndpoints() {
  return new Map([...state.endpoints].filter(([, ep]) => !hiddenReason(ep)));
}

/** After anything that hides or shows endpoints: every list, count and view follows. */
function visibilityChanged() {
  const scroll = $detail.scrollTop;
  for (const key of [...state.selectedForExport]) {
    const ep = state.endpoints.get(key);
    if (!ep || hiddenReason(ep)) state.selectedForExport.delete(key);
  }
  const selected = state.selectedKey && state.endpoints.get(state.selectedKey);
  if (selected && hiddenReason(selected)) state.selectedKey = null;
  updateStats();
  updateSelectBar();
  renderEndpointList();
  scheduleValueSearch();
  if (state.selectedKey) rerenderMarkedTab();
  else renderGlobalOverview();
  $detail.scrollTop = scroll;
}

function hideServer(baseUrl) {
  state.hiddenServers.add(baseUrl);
  state.shownServers.delete(baseUrl);
  visibilityChanged();
  showToast(`Hidden: ${baseUrl.replace(/^https?:\/\//, "")}`);
}

/** Show a server again, also when a public rule would hide it: the user asked to see it. */
function restoreServer(baseUrl) {
  state.hiddenServers.delete(baseUrl);
  state.shownServers.add(baseUrl);
  visibilityChanged();
}

/** What the public rules keep out of sight, for the bar and the Domains list. */
function publicHiddenSummary() {
  const domains = new Set();
  let requests = 0;
  let endpoints = 0;
  for (const ep of state.endpoints.values()) {
    const reason = hiddenReason(ep);
    if (reason !== "public-domain" && reason !== "public-request") continue;
    domains.add(ep.baseUrl);
    requests += ep.hitCount;
    endpoints++;
  }
  return { domains: domains.size, requests, endpoints };
}

function renderHiddenServersBar() {
  const hiddenPublic = publicHiddenSummary();
  if (state.hiddenServers.size === 0 && hiddenPublic.endpoints === 0) {
    $hiddenBar.classList.remove("visible");
    $hiddenBar.innerHTML = "";
    return;
  }

  $hiddenBar.classList.add("visible");
  let html = "<span>Hidden:</span>";
  for (const server of state.hiddenServers) {
    const short = server.replace(/^https?:\/\//, "");
    html += `<span class="hidden-server-tag" data-server="${escAttr(server)}" title="Click to restore">
      ${escHtml(short)} <span class="restore-x">✕</span>
    </span>`;
  }
  if (hiddenPublic.endpoints > 0) {
    html += `<button class="hidden-server-tag public-hidden" data-open-domains
      title="Public domains and requests are hidden. Manage them under Domains in All endpoints · overview">
      public traffic: ${hiddenPublic.requests} request${hiddenPublic.requests === 1 ? "" : "s"}, ${hiddenPublic.domains} domain${hiddenPublic.domains === 1 ? "" : "s"}
      <span class="restore-x">→</span></button>`;
  }
  $hiddenBar.innerHTML = html;

  $hiddenBar.querySelectorAll(".hidden-server-tag[data-server]").forEach(tag => {
    tag.addEventListener("click", () => restoreServer(tag.dataset.server));
  });
  $hiddenBar.querySelector("[data-open-domains]")?.addEventListener("click", () => {
    state.detailTab = "overview";
    showGlobalOverview();
    const domains = $("domainsSection");
    if (domains) {
      domains.open = true;
      domains.scrollIntoView({ block: "nearest" });
    }
  });
}

// ═══════════════════════════════════════════════════════════════════
// Endpoint List Rendering
// ═══════════════════════════════════════════════════════════════════

function selectEndpoint(key) {
  if (state.selectedKey !== key) {
    state.logExpanded = false;
    state.logExpandedRows.clear();
  }
  state.selectedKey = key;
  renderEndpointList();
  renderDetail(key);
}

function showGlobalOverview() {
  state.selectedKey = null;
  renderEndpointList();
  renderGlobalOverview();
}

function renderEndpointList() {
  const filtered = getFilteredEndpoints();

  // Group by baseUrl
  const groups = new Map();
  for (const [key, ep] of filtered) {
    if (!groups.has(ep.baseUrl)) groups.set(ep.baseUrl, []);
    groups.get(ep.baseUrl).push([key, ep]);
  }

  const sortedGroups = [...groups.entries()].sort((a, b) => {
    const countA = a[1].reduce((s, [, ep]) => s + ep.hitCount, 0);
    const countB = b[1].reduce((s, [, ep]) => s + ep.hitCount, 0);
    return countB - countA;
  });

  let html = "";

  // Apply select-mode class for CSS targeting
  $list.classList.toggle("select-mode", state.selectMode);

  if (state.endpoints.size > 0) {
    html += `<div class="home-item${state.selectedKey ? "" : " selected"}" data-overview-home role="button" tabindex="0">◎ All endpoints · overview</div>`;
  }

  for (const [server, endpoints] of sortedGroups) {
    endpoints.sort((a, b) => {
      const pathCmp = a[1].path.localeCompare(b[1].path);
      return pathCmp !== 0 ? pathCmp : methodOrder(a[1].method) - methodOrder(b[1].method);
    });

    const shortServer = server.replace(/^https?:\/\//, "");
    const isCollapsed = state.collapsedServers.has(server);

    html += `<div class="server-group${isCollapsed ? " collapsed" : ""}" data-server="${escAttr(server)}">`;
    html += `<div class="server-header" data-server="${escAttr(server)}">
      <span class="server-collapse-icon">▾</span>
      <span class="server-header-name">⬡ ${escHtml(shortServer)} (${endpoints.length})</span>
      <button class="server-hide-btn" data-server="${escAttr(server)}" title="Hide this domain">✕</button>
    </div>`;

    html += `<div class="server-endpoints">`;
    for (let i = 0; i < endpoints.length; i++) {
      const [key, ep] = endpoints[i];
      const selected = key === state.selectedKey ? " selected" : "";
      const authIcon = ep.authScheme ? `<span class="auth-icon" title="Authenticated">🔒</span>` : "";
      const displayPath = escHtml(ep.path).replace(
        /\{([^}]+)\}/g, '<span class="param">{$1}</span>'
      );
      const checked = state.selectedForExport.has(key) ? "checked" : "";
      const isLast = i === endpoints.length - 1;
      const branch = isLast ? "└─" : "├─";

      // Flag dot
      const flagColor = state.endpointFlags.get(key);
      const flagObj = flagColor ? FLAG_COLORS.find(f => f.id === flagColor) : null;
      const flagDotHtml = flagObj
        ? `<span class="flag-dot" style="background:${flagObj.hex}" title="${flagObj.label}"></span>`
        : `<span class="flag-dot empty" title="Add flag"></span>`;

      html += `
        <div class="endpoint-item${selected}" data-key="${escAttr(key)}">
          <input type="checkbox" class="endpoint-checkbox" data-key="${escAttr(key)}" ${checked}>
          <span class="tree-branch">${branch}</span>
          <span class="method-badge ${ep.method}">${ep.method.toUpperCase()}</span>
          <span class="endpoint-path">${displayPath}</span>
          ${authIcon}
          <span class="flag-dot-wrap" data-key="${escAttr(key)}">${flagDotHtml}</span>
          <span class="endpoint-count">×${ep.hitCount}</span>
        </div>`;
    }
    html += `</div></div>`;
  }

  if (!html) {
    html = `<div class="detail-empty" style="height:200px">
      <span style="color:var(--text-muted)">No endpoints match</span>
    </div>`;
  }

  $list.innerHTML = html;

  const home = $list.querySelector("[data-overview-home]");
  if (home) {
    home.addEventListener("click", showGlobalOverview);
    home.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      e.preventDefault();
      showGlobalOverview();
    });
  }
  if (!state.selectedKey) scheduleGlobalOverview();

  // Click handlers — endpoints
  $list.querySelectorAll(".endpoint-item").forEach(el => {
    el.addEventListener("click", (e) => {
      // Checkbox → selection mode only
      if (e.target.classList.contains("endpoint-checkbox")) {
        const key = e.target.dataset.key;
        if (e.target.checked) {
          state.selectedForExport.add(key);
        } else {
          state.selectedForExport.delete(key);
        }
        updateSelectBar();
        return;
      }

      // Flag dot → open picker
      if (e.target.classList.contains("flag-dot")) {
        e.stopPropagation();
        const wrap = e.target.closest(".flag-dot-wrap");
        if (wrap) openFlagPicker(wrap.dataset.key, e.target);
        return;
      }

      // Inside global flag picker → ignore
      if (e.target.closest(".flag-picker-global")) return;

      selectEndpoint(el.dataset.key);
    });
  });

  // Click handlers — server header collapse/expand
  $list.querySelectorAll(".server-header").forEach(hdr => {
    hdr.addEventListener("click", (e) => {
      if (e.target.closest(".server-hide-btn")) return; // don't collapse when hiding
      const server = hdr.dataset.server;
      const group = hdr.closest(".server-group");
      if (state.collapsedServers.has(server)) {
        state.collapsedServers.delete(server);
        group?.classList.remove("collapsed");
      } else {
        state.collapsedServers.add(server);
        group?.classList.add("collapsed");
      }
    });
  });

  // Click handlers — hide server
  $list.querySelectorAll(".server-hide-btn").forEach(btn => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      hideServer(btn.dataset.server);
    });
  });
}

// ═══════════════════════════════════════════════════════════════════
// Detail Panel
// ═══════════════════════════════════════════════════════════════════

let overviewFields = [];
const overviewValueStates = new Map();

// Keep the user's disclosure choice when a capture or mark redraws this overview.
function reviewSection(id, title, count, content) {
  return `<details class="review-section" id="${id}"${$(id)?.open ? " open" : ""}>
    <summary>${title} <span class="review-count">${count}</span></summary>${content}</details>`;
}

function renderOverview(ep, endpointKey) {
  overviewValueStates.clear();
  const review = summarizePrivacy(ep, endpointKey, state.sensitiveRules);
  overviewFields = review.filtered.concat(review.potential);
  const latest = ep.snapshots[ep.snapshots.length - 1];
  const table = (rows, offset) => rows.length ? `<div class="overview-fields"><table class="param-table">
    <tr><th>Field</th><th>Category</th><th>Value</th><th></th></tr>
    ${rows.map((row, i) => `<tr>
      <td><span class="overview-source">${row.where}</span> ${escText(row.path || "(root)")}
        ${row.count > 1 ? `<span class="overview-source">×${row.count}</span>` : ""}</td>
      <td>${catChipHtml(row.categoryId)}
        ${row.source === "automatic" ? `<span class="overview-source">automatic</span>` : ""}
        ${row.valueKey !== undefined ? `<span class="overview-source">exact value</span>` : ""}</td>
      <td><code>${escText(row.marker === "" ? '""' : String(row.marker))}</code>
        <button class="header-reveal" data-overview-reveal="${offset + i}" aria-expanded="false" aria-controls="overviewValue_${offset + i}" aria-label="Show captured value" title="Show captured value">👁</button>
        <div class="overview-value" id="overviewValue_${offset + i}" hidden>
          <pre></pre>
          <div class="overview-pagination"${row.count === 1 ? " hidden" : ""}>
            <button class="btn btn-sm" data-overview-page="-1" data-overview-index="${offset + i}" aria-label="Previous captured value">←</button>
            <span class="overview-source" aria-live="polite"></span>
            <button class="btn btn-sm" data-overview-page="1" data-overview-index="${offset + i}" aria-label="Next captured value">→</button>
          </div>
        </div>
      </td>
      <td><button class="btn btn-sm" data-overview-field="${offset + i}">${!row.editable ? "View" : row.source === "suggested" ? "Mark…" : "Edit…"}</button></td>
    </tr>`).join("")}</table></div>` : `<p class="overview-note">None found in the captured samples.</p>`;
  return `<div class="detail-section" data-detail-tabs="overview">
    <div class="overview-summary">
      <span>${escText(ep.baseUrl)}</span>
      <span>${ep.hitCount} requests observed</span>
      ${latest ? `<span>Latest status: ${escText(String(latest.responseStatus))}</span>` : ""}
    </div>
    <h3 class="review-title">Fields to review <span class="review-count">${review.potential.length}</span></h3>
    ${review.potential.length ? `<p class="overview-note">Suggested from field names. Check a value before choosing Mark…</p>
      ${table(review.potential, review.filtered.length)}` : `<p class="overview-note">No field-name suggestions for this endpoint.</p>`}
    ${reviewSection("endpointReviewed", "Marked &amp; automatically filtered", review.filtered.length,
      `${table(review.filtered, 0)}<button class="btn btn-sm" data-sens-action="export">Export marks</button>
       <button class="btn btn-sm" data-sens-action="import">Import marks</button>`)}
  </div>`;
}

/** Review state of the Values tab, kept for the session. The values are shown: the tab exists to pick the sensitive ones. */
const valuesView = {
  group: "field", sort: "az", filter: "", unmarked: false, splitUrls: false, category: "",
  optionsOpen: false, folded: new Set(),
  shown: true, selected: new Set(), endpointKey: null, visible: [], groups: [], matching: [], page: 0, pageCount: 1,
  revealed: new Set() // texts shown by a click on their bullets while hidden or marked; reset with the tab
};
const PAGE_SIZE = 500; // values still to review per page; marked ones do not count (see paginate)

function renderValuesTab() {
  const view = valuesView;
  const select = (name, current, options) =>
    `<select data-values="${name}">${options.map(([value, label]) =>
      `<option value="${value}"${value === current ? " selected" : ""}>${label}</option>`).join("")}</select>`;
  $("valuesTab").innerHTML = `<div id="valuesNote"></div>
    <div class="values-controls">
      ${state.selectedKey ? `<input type="search" data-values="filter" placeholder="Filter values…" value="${escText(view.filter)}" aria-label="Filter values">` : ""}
      <label><input type="checkbox" data-values="unmarked"${view.unmarked ? " checked" : ""}> Only unmarked</label>
      <button class="btn btn-sm" data-values-toggle></button>
      <button class="btn btn-sm" data-values-options aria-controls="valuesOptions" aria-expanded="${view.optionsOpen}">List options</button>
    </div>
    <div class="values-controls" id="valuesOptions"${view.optionsOpen ? "" : " hidden"}>
      <label>Group by ${select("group", view.group, [["field", "Field name"], ["type", "Type of value"], ["none", "None"]])}</label>
      <label>Order ${select("sort", view.sort, [["az", "A–Z"], ["sensitive", "Likely sensitive first"]])}</label>
      <label><input type="checkbox" data-values="splitUrls"${view.splitUrls ? " checked" : ""}> Split URLs into parts</label>
    </div>
    <div class="values-controls" id="valuesBulk" hidden>
      <strong id="valuesSelected" role="status"></strong>
      ${catSelectHtml("bulk", view.category, "Choose category…", 'id="valuesCategory"')}
      <button class="btn btn-primary btn-sm" data-values-apply>Mark selected everywhere</button>
      <button class="btn btn-sm" data-values-clear>Clear selection</button>
    </div>
    <div id="valuesPager"></div>
    <div id="valuesList" class="values-scroll"></div>`;
  renderValuesList();
}

function renderValuesList() {
  const view = valuesView;
  const rules = state.sensitiveRules;
  const endpointOnly = state.selectedKey;
  const { values, automaticSecrets } = collectValues(visibleEndpoints(), rules, {
    endpointKey: endpointOnly, splitUrls: view.splitUrls
  });
  const needle = endpointOnly ? view.filter.trim().toLowerCase() : "";
  // The search bar narrows the all-endpoints list too: by the value, the field name or where it occurs
  const search = allSearch();
  const searched = (v) => !search || v.text.toLowerCase().includes(search) || v.name.toLowerCase().includes(search)
    || v.fields.some(field => field.toLowerCase().includes(search));
  // Ranked before the limit: values that look personal must not be cut off by it
  const done = v => v.exact || v.ruled === v.count; // marked everywhere it occurs: stays hidden
  let todo = 0, markedCount = 0, occurrences = 0;
  const matching = rankValues(values.filter(v => {
    if ((needle && !v.text.toLowerCase().includes(needle)) || !searched(v)) return false;
    occurrences += v.count;
    if (done(v)) {
      markedCount++;
      return !view.unmarked;
    }
    todo++;
    return true;
  }), view.sort);
  // Every matching value is on some page. A page lists the groups it touches (a group that carries on from
  // the previous page says so); marking a value lets the next one move up. Kept, so that a group's number
  // in a handler is the one that was drawn.
  view.matching = matching;
  const pages = paginate(groupValues(matching, view.group, view.sort), done, PAGE_SIZE);
  view.pageCount = Math.max(1, pages.length);
  view.page = Math.min(view.page, view.pageCount - 1);
  view.groups = (pages[view.page] || []).map(({ group, values, continued }) => ({ ...group, all: group.values, values, continued }));
  const visible = view.groups.flatMap(group => group.values);
  view.visible = visible;
  const index = new Map(visible.map((v, i) => [v, i]));
  let rows = "";
  view.groups.forEach((group, g) => {
    // Alternating groups get a light background, and a blank line follows each group
    const band = g % 2 ? " values-band" : "";
    const folded = view.folded.has(group.label);
    rows += `<tbody${folded ? ' class="values-folded"' : ""}>`;
    if (group.label) {
      const all = group.all.every(v => view.selected.has(v.text)); // the whole group, also on other pages
      const current = group.key ? keyDecision(rules, group.key) : undefined;
      const explicit = group.key ? rules.keys[group.key] : undefined;
      const groupMark = group.key
        ? `<span class="values-group-mark">${catSelectHtml("group", current, `Mark all “${group.key}” as…`,
            `data-index="${g}" title="Mark every &quot;${escAttr(group.key)}&quot; field on all endpoints" aria-label="Kind of data for every ${escAttr(group.key)} field"`)}${current
            ? ` <button class="header-reveal" data-values-group-remove="${g}" title="${explicit ? "Remove the mark for" : "Stop masking automatically"} every ${escAttr(group.key)} field">✕</button>` : ""}</span>`
        : "";
      rows += `<tr class="values-group${band}"><td colspan="6"><div class="values-group-head"><div class="values-group-title">
        <input type="checkbox" data-values-group="${g}"${all ? " checked" : ""} aria-label="Select all values in ${escAttr(group.label)}">
        <button class="values-fold" data-values-fold="${g}" aria-expanded="${!folded}">${escText(group.label)}</button>
        <span class="overview-source">${group.all.length}${group.continued ? ", continued" : ""}</span>
        ${view.sort === "sensitive" && group.hint && !current ? `<span class="values-hint">looks like ${escText(categoryById(rules, group.hint).label)}</span>` : ""}</div>${groupMark}</div></td></tr>`;
    }
    for (const v of group.values) {
      const i = index.get(v);
      const partial = v.exact ? null : partMaskedUrl(v.text); // a URL with marked parts keeps them hidden
      const display = partial ? partial.masked : v.text;
      const clip = (text) => escText(text.length > 160 ? `${text.slice(0, 160)}…` : text);
      const shownText = view.revealed.has(v.text) ? clip(v.text)
        : view.shown && !done(v) ? clip(display)
        : `<span class="values-hidden" data-values-reveal="${i}" role="button" tabindex="0" title="${REVEAL_HINT}">${partBullets(v.text)}</span> <span class="overview-source">(${[...v.text].length})</span>`;
      const status = v.ruled ? `${v.ruled === v.count ? "marked" : `${v.ruled} of ${v.count} marked`} by field`
        : partial ? `${escText(partial.label)} (URL part)` : "";
      const marked = `${status ? `<span class="overview-source">${status}</span> ` : ""}${catSelectHtml("row", v.exact, "Mark as…",
        `data-index="${i}" aria-label="Kind of data for this value"`)}${v.exact
          ? ` <button class="header-reveal" data-values-remove="${i}" title="Remove mark">✕</button>` : ""}`;
      rows += `<tr class="${band.trim()}">
        <td><input type="checkbox" data-values-row="${i}"${view.selected.has(v.text) ? " checked" : ""} aria-label="Select value"></td>
        <td class="values-text">${shownText}</td><td>${escText(v.type)}</td><td>×${v.count}</td>
        <td class="overview-source">${v.fields.map(escText).join(", ")}${v.moreFields ? ` +${v.moreFields}` : ""}</td>
        <td>${marked}</td></tr>`;
    }
    if (group.label) rows += `<tr class="values-spacer" aria-hidden="true"><td colspan="6"></td></tr>`;
    rows += "</tbody>";
  });

  $("valuesNote").innerHTML = `<div class="values-summary"><strong>${todo} to review</strong>
    <span>${markedCount} marked</span><span title="${occurrences} occurrence${occurrences === 1 ? "" : "s"}">${todo + markedCount} unique value${todo + markedCount === 1 ? "" : "s"}</span>
    ${automaticSecrets ? `<span>${automaticSecrets} secret occurrences excluded from inventory</span>` : ""}</div>`;
  // Not part of the scrolling rows: it stays in view, so it is clear that there is more than what is shown
  $("valuesPager").innerHTML = view.pageCount > 1
    ? `<div class="values-pager" role="navigation" aria-label="Pages of values">
        <span><strong>Page ${view.page + 1} of ${view.pageCount}</strong> · ${visible.length} of ${matching.length} values on this page</span>
        <button class="btn btn-sm" data-values-page="-1"${view.page === 0 ? " disabled" : ""}>‹ Previous</button>
        <button class="btn btn-sm" data-values-page="1"${view.page === view.pageCount - 1 ? " disabled" : ""}>Next ›</button>
      </div>`
    : "";
  // The rows scroll under the column titles; the list element stays, so the scroll position survives a re-render
  $("valuesList").innerHTML = visible.length
    ? `<table class="param-table values-table">
      <thead><tr><th></th><th>Value</th><th>Type</th><th>Count</th><th>Where</th><th>Marked</th></tr></thead>
      ${rows}</table>`
    : `<p class="overview-note">${view.unmarked && markedCount ? "All matching values are marked. Turn off Only unmarked to see them." : "No values match."}</p>`;
  const toggle = $detail.querySelector("[data-values-toggle]");
  toggle.textContent = view.shown ? "Hide values" : "Show values";
  toggle.setAttribute("aria-pressed", String(view.shown));
  updateValuesSelection();
}

/** Only values that match the filter can be marked, on every page, so the count and the action follow those. */
function selectedValues() {
  return valuesView.matching.filter(v => valuesView.selected.has(v.text));
}

function updateValuesSelection() {
  const chosen = valuesView.selected.size ? selectedValues().length : 0;
  $("valuesBulk").hidden = chosen === 0;
  $("valuesSelected").textContent = `${chosen} selected`;
  $detail.querySelector("[data-values-apply]").disabled = !valuesView.category;
}

function setValuesSelected(values, selected) {
  for (const v of values) {
    if (selected) valuesView.selected.add(v.text);
    else valuesView.selected.delete(v.text);
  }
  renderValuesList();
}

function applyValuesMark() {
  const rules = state.sensitiveRules;
  if (!valuesView.category) {
    showToast("Choose a kind of data first");
    return;
  }
  const chosen = selectedValues();
  if (chosen.length === 0) {
    showToast("No values selected");
    return;
  }
  for (const v of chosen) {
    setValueRule(rules, v.text, valuesView.category);
    valuesView.selected.delete(v.text);
  }
  keepScroll(sensitiveRulesChanged);
  showToast(`Marked ${chosen.length} value${chosen.length === 1 ? "" : "s"} everywhere as ${categoryById(rules, valuesView.category).label}`);
}

/** Marking rebuilds the detail view; the list stays where the user is working. */
function keepScroll(action, listId = "valuesList") {
  const outer = $detail.scrollTop;
  const top = $(listId)?.scrollTop ?? 0;
  action();
  $detail.scrollTop = outer;
  const list = $(listId); // the rebuild made a new one
  if (list) list.scrollTop = top;
}

$detail.addEventListener("click", (e) => {
  if (!e.target.closest("#valuesTab")) return;
  const options = e.target.closest("[data-values-options]");
  const fold = e.target.closest("[data-values-fold]");
  if (options) {
    valuesView.optionsOpen = !valuesView.optionsOpen;
    options.setAttribute("aria-expanded", String(valuesView.optionsOpen));
    $("valuesOptions").hidden = !valuesView.optionsOpen;
  } else if (fold) {
    const label = valuesView.groups[Number(fold.dataset.valuesFold)].label;
    const folded = fold.closest("tbody").classList.toggle("values-folded");
    if (folded) valuesView.folded.add(label);
    else valuesView.folded.delete(label);
    fold.setAttribute("aria-expanded", String(!folded));
  } else if (e.target.closest("[data-values-clear]")) {
    valuesView.selected.clear();
    renderValuesList();
  } else if (e.target.closest("[data-values-toggle]")) {
    valuesView.shown = !valuesView.shown;
    valuesView.revealed.clear(); // Hide values conceals everything again, clicked rows included
    renderValuesList();
  } else if (e.target.closest("[data-values-page]")) {
    valuesView.page += Number(e.target.closest("[data-values-page]").dataset.valuesPage);
    renderValuesList();
    $("valuesList").scrollTop = 0;
  } else if (e.target.closest("[data-values-reveal]")) {
    valuesView.revealed.add(valuesView.visible[Number(e.target.closest("[data-values-reveal]").dataset.valuesReveal)].text);
    renderValuesList();
  } else if (e.target.closest("[data-values-apply]")) {
    applyValuesMark();
  } else {
    const groupRemove = e.target.closest("[data-values-group-remove]");
    if (groupRemove) {
      const group = valuesView.groups[Number(groupRemove.dataset.valuesGroupRemove)];
      const rules = state.sensitiveRules;
      if (rules.keys[group.key]) deleteKeyRule(rules, group.key);
      else setKeyRule(rules, group.key, "keep"); // an automatic mark stops only by a decision of its own
      keepScroll(sensitiveRulesChanged);
      return;
    }
    const remove = e.target.closest("[data-values-remove]");
    if (!remove) return;
    deleteValueRule(state.sensitiveRules, valuesView.visible[Number(remove.dataset.valuesRemove)].text);
    keepScroll(sensitiveRulesChanged);
  }
});

$detail.addEventListener("change", (e) => {
  if (!e.target.closest("#valuesTab")) return;
  const target = e.target;
  if (target.matches("[data-values-group]")) {
    const group = valuesView.groups[Number(target.dataset.valuesGroup)];
    setValuesSelected(group.all, target.checked);
  } else if (target.matches("[data-values-row]")) {
    setValuesSelected([valuesView.visible[Number(target.dataset.valuesRow)]], target.checked);
  } else if (target.dataset.values) {
    const name = target.dataset.values;
    if (name === "group") valuesView.folded.clear();
    valuesView[name] = target.type === "checkbox" ? target.checked : target.value;
    valuesView.page = 0;
    if (name !== "filter") renderValuesList();
  }
});

$detail.addEventListener("keydown", (e) => {
  const hidden = e.target.closest?.("[data-values-reveal]");
  if (!hidden || (e.key !== "Enter" && e.key !== " ")) return;
  e.preventDefault();
  valuesView.revealed.add(valuesView.visible[Number(hidden.dataset.valuesReveal)].text);
  renderValuesList();
});

$detail.addEventListener("input", (e) => {
  if (e.target.dataset.values !== "filter") return;
  valuesView.filter = e.target.value;
  valuesView.page = 0;
  renderValuesList();
});

// ─── Dates ────────────────────────────────────────────────────────
// Dates are mostly harmless, but not a date of birth. One decision per field name: sensitive or not.

/** Review state of the Dates tab, kept for the session. */
const datesView = { filter: "", undecided: false, shown: true, fields: [] };

function renderDatesTab() {
  const view = datesView;
  $("datesTab").innerHTML = `<div class="values-controls">
      ${state.selectedKey ? `<input type="search" data-dates="filter" placeholder="Filter field names…" value="${escText(view.filter)}" aria-label="Filter field names">` : ""}
      <label><input type="checkbox" data-dates="undecided"${view.undecided ? " checked" : ""}> Only undecided</label>
      <button class="btn btn-sm" data-dates-toggle></button>
    </div>
    <div class="values-controls" id="datesActions"></div>
    <div id="datesNote"></div>
    <div id="datesList" class="values-scroll"></div>`;
  renderDatesList();
}

/** Category of a field name that is marked sensitive without a choice of kind. */
const defaultDateCategory = (field) => field.birth ? "birthdate" : "date";
const isSensitiveDecision = (field) => !!field.decision && field.decision !== "keep";

function renderDatesList() {
  const view = datesView;
  const rules = state.sensitiveRules;
  const endpointOnly = state.selectedKey;
  const needle = endpointOnly ? view.filter.trim().toLowerCase() : "";
  // Kept, so that the number of a field in a handler is the row that was drawn
  const search = allSearch();
  const fields = collectDateFields(visibleEndpoints(), rules, { endpointKey: endpointOnly }).fields
    .filter(f => (!needle || f.key.toLowerCase().includes(needle)) && !(view.undecided && f.decision)
      && (!search || f.key.toLowerCase().includes(search) || f.examples.some(example => example.toLowerCase().includes(search))));
  view.fields = fields;

  const birthTodo = fields.filter(f => f.birth && !f.decision).length;
  const otherTodo = fields.filter(f => !f.birth && !f.decision).length;
  $("datesActions").innerHTML = `<button class="btn btn-primary btn-sm" data-dates-bulk="birth"${birthTodo ? "" : " disabled"}>Mark ${birthTodo} birth-related as ${escText(categoryById(rules, "birthdate").label)}</button>
    <button class="btn btn-sm" data-dates-bulk="rest"${otherTodo ? "" : " disabled"}>Mark ${otherTodo} other undecided as Not sensitive</button>`;

  let rows = "";
  let tier = null;
  let band = "";
  let tiers = 0;
  const spacer = `<tr class="values-spacer" aria-hidden="true"><td colspan="5"></td></tr>`;
  fields.forEach((f, i) => {
    if (f.birth !== tier) {
      if (tier !== null) rows += spacer;
      tier = f.birth;
      band = tiers++ % 2 ? " values-band" : "";
      rows += `<tr class="values-group${band}"><td colspan="5"><div class="values-group-head">${f.birth ? "Birth-related" : "Other date fields"}
        <span class="overview-source">${fields.filter(x => x.birth === f.birth).length}</span></div></td></tr>`;
    }
    const sensitive = isSensitiveDecision(f);
    const concealed = sensitive || !view.shown; // a field marked sensitive stays hidden
    const examples = f.examples.map(text => concealed ? concealedTextHtml(text) : escText(text.length > 40 ? `${text.slice(0, 40)}…` : text)).join(", ");
    rows += `<tr class="${band.trim()}">
      <td><code>${escText(f.key)}</code></td>
      <td class="overview-source">${f.formats.map(([name, n]) => `${escText(name)} ×${n}`).join(", ")}</td>
      <td class="values-text">${examples}</td>
      <td class="overview-source">${f.endpoints} endpoint${f.endpoints === 1 ? "" : "s"} · ×${f.count}</td>
      <td><div class="date-decision">
        <button class="btn btn-sm date-choice" data-dates-set="${i}" data-choice="sensitive" aria-pressed="${sensitive}">Sensitive</button>
        <button class="btn btn-sm date-choice" data-dates-set="${i}" data-choice="keep" aria-pressed="${f.decision === "keep"}">Not sensitive</button>
        ${catSelectHtml("datekey", sensitive ? f.decision : "", "Kind of data…", `data-index="${i}" aria-label="Kind of data for every ${escAttr(f.key)} field"`)}
        ${f.decision ? `<button class="header-reveal" data-dates-remove="${i}" title="${rules.keys[f.key] ? "Remove the decision for" : "Stop masking automatically"} every ${escAttr(f.key)} field" aria-label="${rules.keys[f.key] ? "Remove the decision for" : "Stop masking automatically"} ${escAttr(f.key)}">✕</button>` : ""}
      </div></td></tr>`;
  });
  if (tier !== null) rows += spacer;

  const sensitiveCount = fields.filter(isSensitiveDecision).length;
  const keepCount = fields.filter(f => f.decision === "keep").length;
  $("datesNote").innerHTML = `<p class="overview-note">${fields.length} date field${fields.length === 1 ? "" : "s"} in ${endpointOnly ? "this endpoint" : "all endpoints"}:
      ${fields.length - sensitiveCount - keepCount} undecided, ${sensitiveCount} sensitive, ${keepCount} not sensitive.
      A decision applies to every field with that exact name, on all endpoints. <strong>Not sensitive</strong> keeps the real date in masked exports;
      undecided dates stay type markers such as <code>&lt;date&gt;</code>. Fields of a date of birth come first.</p>`;
  $("datesList").innerHTML = fields.length
    ? `<table class="param-table values-table dates-table">
      <tr><th>Field name</th><th>Found as</th><th>Example</th><th>Where</th><th>Decision</th></tr>${rows}</table>`
    : `<p class="overview-note">${needle || view.undecided ? "No date fields match." : "No date fields found in the captured traffic yet."}</p>`;
  const toggle = $detail.querySelector("[data-dates-toggle]");
  toggle.textContent = view.shown ? "🙈 Hide values" : "👁 Show values";
  toggle.setAttribute("aria-pressed", String(view.shown));
}

function applyDatesBulk(which) {
  const rules = state.sensitiveRules;
  const birth = which === "birth";
  const targets = datesView.fields.filter(f => !f.decision && f.birth === birth);
  if (targets.length === 0) return;
  const id = birth ? "birthdate" : "keep";
  for (const f of targets) setKeyRule(rules, f.key, id);
  keepScroll(sensitiveRulesChanged, "datesList");
  showToast(`Marked ${targets.length} date field${targets.length === 1 ? "" : "s"} as ${categoryById(rules, id).label}`);
}

$detail.addEventListener("click", (e) => {
  if (!e.target.closest("#datesTab")) return;
  const rules = state.sensitiveRules;
  if (e.target.closest("[data-dates-toggle]")) {
    datesView.shown = !datesView.shown;
    renderDatesList();
    return;
  }
  const bulk = e.target.closest("[data-dates-bulk]");
  if (bulk) {
    applyDatesBulk(bulk.dataset.datesBulk);
    return;
  }
  const set = e.target.closest("[data-dates-set]");
  if (set) {
    const field = datesView.fields[Number(set.dataset.datesSet)];
    if (set.dataset.choice === "keep") setKeyRule(rules, field.key, "keep");
    else if (isSensitiveDecision(field)) return; // already sensitive: the chosen kind stays
    else setKeyRule(rules, field.key, defaultDateCategory(field));
    keepScroll(sensitiveRulesChanged, "datesList");
    return;
  }
  const remove = e.target.closest("[data-dates-remove]");
  if (remove) {
    const field = datesView.fields[Number(remove.dataset.datesRemove)];
    if (rules.keys[field.key]) deleteKeyRule(rules, field.key);
    else setKeyRule(rules, field.key, "keep"); // an automatic mark stops only by a decision of its own
    keepScroll(sensitiveRulesChanged, "datesList");
  }
});

$detail.addEventListener("change", (e) => {
  const name = e.target.closest?.("#datesTab") && e.target.dataset.dates;
  if (!name) return;
  datesView[name] = e.target.type === "checkbox" ? e.target.checked : e.target.value;
  if (name !== "filter") renderDatesList();
});

$detail.addEventListener("input", (e) => {
  if (e.target.dataset.dates !== "filter") return;
  datesView.filter = e.target.value;
  renderDatesList();
});

// ─── All endpoints ───────────────────────────────────────────────

let globalKeys = [];
let _globalTimer = null;
/** What the user ticked and chose in the field-name rows; kept when the view refreshes while captures arrive. */
const globalPicks = { checked: new Set(), category: new Map() };

/** Refresh the all-endpoints view at most every 400 ms while captures arrive, and never while the user types in it. */
function scheduleGlobalOverview() {
  if (_globalTimer) return;
  _globalTimer = setTimeout(() => {
    _globalTimer = null;
    if (state.selectedKey || state.endpoints.size === 0) return;
    if ($detail.contains(document.activeElement) && /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName)) {
      scheduleGlobalOverview();
      return;
    }
    renderGlobalOverview();
  }, 400);
}

function renderGlobalOverview() {
  if (state.selectedKey || state.endpoints.size === 0) return;
  closeSensitivePicker();
  ensureValueMatches(); // a redraw for another reason (captures arriving) must not use the matches of an older search
  if (state.detailTab !== "values" && state.detailTab !== "dates") state.detailTab = "overview";
  if (valuesView.endpointKey !== null) {
    valuesView.endpointKey = null;
    valuesView.page = 0;
    valuesView.selected.clear();
    valuesView.revealed.clear();
  }
  const rules = state.sensitiveRules;
  const visible = visibleEndpoints();
  const q = allSearch();
  // With a search, the review covers the endpoints that match it
  const subset = q ? new Map([...visible].filter(([key, ep]) => matchesSearch(key, ep))) : visible;
  const report = summarizeAll(subset, rules);
  const t = report.totals;
  const unique = collectValues(subset, rules).values.length;
  // A field name is listed when its own text matches the search, or it occurs in an endpoint that does
  const wide = q ? summarizeAll(visible, rules) : report;
  const inSubset = new Set([...report.keys, ...report.automaticKeys].map(k => k.key));
  const nameShown = (k) => !q || k.key.toLowerCase().includes(q) || inSubset.has(k.key);
  const keyList = wide.keys.filter(nameShown);
  const autoList = wide.automaticKeys.filter(nameShown);
  globalKeys = keyList.slice(0, 100);
  const label = (id) => catChipHtml(id);

  const keyRows = globalKeys.map((k, i) => `<tr>
    <td><input type="checkbox" data-global-key="${i}" data-name="${escAttr(k.key)}"${globalPicks.checked.has(k.key) ? " checked" : ""} aria-label="Select ${escText(k.key)}"></td>
    <td><code>${escText(k.key)}</code></td>
    <td>${catSelectHtml("global", globalPicks.category.get(k.key) || k.categoryId, "Choose…", `data-global-category="${i}" data-name="${escAttr(k.key)}" aria-label="Kind of data for ${escAttr(k.key)}"`)}</td>
    <td>${k.endpoints} endpoint${k.endpoints === 1 ? "" : "s"}</td><td>×${k.count}</td></tr>`).join("");

  // Domains, hidden ones too: this is where public traffic is switched on and off per domain
  const matchedBases = q ? new Set([...state.endpoints].filter(([key, ep]) => matchesSearch(key, ep)).map(([, ep]) => ep.baseUrl)) : null;
  const domains = domainRows().filter(d => !matchedBases || matchedBases.has(d.base));
  const domainStatus = (d) => d.hidden === 0 ? "Visible"
    : d.hidden < d.endpoints ? `${d.hidden} of ${d.endpoints} endpoints hidden (public requests)`
    : d.reasons.has("domain") ? "Hidden by you"
    : d.reasons.has("public-domain") ? "Hidden (public domain)" : "Hidden (public requests)";
  const domainTable = domains.map(d => {
    const hidden = d.hidden === d.endpoints;
    return `<tr class="${hidden ? "domain-hidden" : ""}">
      <td><code>${escText(d.base.replace(/^https?:\/\//, ""))}</code></td><td>${d.requests}</td><td>${d.endpoints}</td>
      <td class="overview-source">${d.kind ? escText(d.kind) : ""}</td><td class="overview-source">${escText(domainStatus(d))}</td>
      <td><button class="btn btn-sm" data-domain-action="${hidden ? "show" : "hide"}" data-server="${escAttr(d.base)}">${hidden ? "Show" : "Hide"}</button></td></tr>`;
  }).join("");

  const reviewEndpoints = report.endpoints.filter(e => e.suggestions || e.automatic || e.marked);
  const attention = reviewEndpoints.slice(0, 30)
    .map(e => `<tr data-global-open="${escAttr(e.endpointKey)}" tabindex="0" role="button">
      <td><span class="method-badge ${e.endpoint.method}">${e.endpoint.method.toUpperCase()}</span> ${escText(e.endpoint.path)}
        <span class="overview-source">${escText(e.endpoint.baseUrl.replace(/^https?:\/\//, ""))}</span></td>
      <td>${e.suggestions}</td><td>${e.automatic}</td><td>${e.marked}</td></tr>`).join("");

  let marks = "";
  let markCount = 0;
  // With a search, only the marks whose own text matches are listed
  const markShown = (...parts) => !q || parts.join(" ").toLowerCase().includes(q);
  for (const where of BODY_KINDS) {
    for (const [endpointKey, paths] of Object.entries(rules[where])) {
      for (const [path, id] of Object.entries(paths)) {
        if (!markShown(where, path, endpointKey, categoryById(rules, id)?.label)) continue;
        markCount++;
        marks += `<tr><td>${where}: ${escText(path || "(root)")} <span class="overview-source">${escText(endpointKey)}</span></td>
          <td>${label(id)} — this field <button class="header-reveal" data-remove-field="${escText(path)}" data-where="${where}"
            data-endpoint="${escAttr(endpointKey)}" title="Remove mark">✕</button></td></tr>`;
      }
    }
  }
  for (const [key, id] of Object.entries(rules.keys)) {
    if (!markShown("every", key, categoryById(rules, id)?.label)) continue;
    markCount++;
    marks += `<tr><td>every "${escText(key)}"</td><td>${label(id)} — all endpoints
      <button class="header-reveal" data-remove-key="${escText(key)}" title="Remove mark">✕</button></td></tr>`;
  }
  for (const [text, id] of Object.entries(rules.values)) {
    if (!markShown("exact value", text, categoryById(rules, id)?.label)) continue;
    markCount++;
    marks += `<tr><td>exact value ${concealedTextHtml(text)}</td><td>${label(id)} — everywhere
      <button class="header-reveal" data-remove-value="${escText(text)}" title="Remove mark">✕</button></td></tr>`;
  }

  $detail.innerHTML = `<div class="detail-header"><span class="detail-path">All endpoints</span></div>
  <div class="search-notice" id="searchNotice" hidden></div>
  <div class="detail-tabs" role="tablist" aria-label="All endpoints">
    ${[["overview", "Overview"], ["values", "Values"], ["dates", "Dates"]].map(([tab, name]) =>
      `<button class="detail-tab" role="tab" id="detailTab_${tab}" data-detail-tab="${tab}" aria-controls="detailSections">${name}</button>`).join("")}
  </div>
  <div class="sens-hint" hidden></div>
  <div id="detailSections" role="tabpanel">
  <p id="detailTabEmpty" hidden>No captured data for this tab.</p>
  <div class="detail-section" id="globalOverview" data-detail-tabs="overview">
    <div class="overview-summary">
      <span>${t.endpoints} endpoint${t.endpoints === 1 ? "" : "s"}</span><span>${t.servers} server${t.servers === 1 ? "" : "s"}</span>
      <span>${t.requests} requests</span><span>${unique} unique values</span>
    </div>
    <h3 class="review-title">Field names to review <span class="review-count">${keyList.length}</span></h3>
    ${keyRows ? `<p class="overview-note">Select a suggestion to mark that field name on every endpoint.${keyList.length > globalKeys.length ? ` Showing the first ${globalKeys.length}; search to narrow the list.` : ""}</p>
      <div class="overview-fields"><table class="param-table">
      <tr><th><input type="checkbox" data-global-all aria-label="Select all field names"></th><th>Field name</th><th>Kind of data</th><th>Where</th><th>Occurrences</th></tr>
      ${keyRows}</table></div><button class="btn btn-primary btn-sm" data-global-apply>Mark selected everywhere</button>`
      : `<p class="overview-note">No field-name suggestions in this view.</p>`}
    ${reviewSection("domainsSection", "Domains", domains.length, `
      <label class="hide-public"><input type="checkbox" data-hide-public${state.hidePublic ? " checked" : ""}> Hide public domains and requests</label>
      <p class="overview-note">Hidden traffic is excluded from all reviews and exports.</p>
    ${domainTable ? `<div class="overview-fields"><table class="param-table">
      <tr><th>Domain</th><th>Requests</th><th>Endpoints</th><th>Kind</th><th>Status</th><th></th></tr>${domainTable}</table></div>`
      : `<p class="overview-note">No domains match.</p>`}`)}
    ${reviewSection("reviewEndpoints", "Endpoints with findings", reviewEndpoints.length, attention ? `<div class="overview-fields"><table class="param-table">
      <tr><th>Endpoint</th><th>Suggestions</th><th>Automatic</th><th>Marked</th></tr>${attention}</table></div>
      <p class="overview-note">${reviewEndpoints.length > 30 ? "First 30 shown. " : ""}Choose an endpoint to review its fields.</p>` : `<p class="overview-note">No endpoints with findings in this view.</p>`)}
    ${autoList.length ? reviewSection("automaticKeys", "Automatically filtered field names", autoList.length,
      `<p class="overview-note">${autoList.map(k => `<code>${escText(k.key)}</code> ×${k.count} (${k.endpoints} endpoint${k.endpoints === 1 ? "" : "s"})`).join(" · ")}</p>`) : ""}
    ${reviewSection("overviewMarks", "All marks", markCount, `
      <p class="overview-note">Session: ${t.fieldMarks} field marks · ${t.nameMarks} name marks · ${t.valueMarks} exact values · ${t.categories} custom categories</p>
      <button class="btn btn-sm" data-sens-action="export">Export marks</button>
      <button class="btn btn-sm" data-sens-action="import">Import marks</button>
      ${marks ? `<table class="param-table">${marks}</table>` : `<p class="overview-note">No marks in this view.</p>`}`)}
  </div>
  <div class="detail-section" data-detail-tabs="values" id="valuesTab"></div>
  <div class="detail-section" data-detail-tabs="dates" id="datesTab"></div>
  </div>`;
  bindDetailTabs();
  selectDetailTab(state.detailTab);
  updateSearchNotice();
}

/** One row per server: what it holds and why it is hidden, if it is. Hidden servers are listed too. */
function domainRows() {
  const rows = new Map();
  for (const ep of state.endpoints.values()) {
    let row = rows.get(ep.baseUrl);
    if (!row) {
      row = { base: ep.baseUrl, endpoints: 0, requests: 0, hidden: 0, reasons: new Set(), kind: publicDomainKind(ep.baseUrl) };
      rows.set(ep.baseUrl, row);
    }
    row.endpoints++;
    row.requests += ep.hitCount;
    const reason = hiddenReason(ep);
    if (reason) {
      row.hidden++;
      row.reasons.add(reason);
    }
  }
  return [...rows.values()].sort((a, b) => b.requests - a.requests || a.base.localeCompare(b.base));
}

// The search bar also drives the all-endpoints view: the search text, while no endpoint is selected.
const allSearch = () => state.selectedKey ? "" : state.textFilter;

let _searchTimer = null;
/** Follow the search bar while typing: soon enough to feel immediate, once for a burst of keystrokes. */
function scheduleAllEndpointsSearch() {
  clearTimeout(_searchTimer);
  _searchTimer = setTimeout(refreshAllEndpointsSearch, 80);
}

function refreshAllEndpointsSearch() {
  if (state.selectedKey || state.endpoints.size === 0) return;
  // Endpoints that hold the value count as matches: know them before drawing, not 200 ms later
  ensureValueMatches();
  if (state.detailTab === "values" && $("valuesList")) {
    valuesView.page = 0;
    renderValuesList();
    updateSearchNotice();
  } else if (state.detailTab === "dates" && $("datesList")) {
    renderDatesList();
    updateSearchNotice();
  } else {
    renderGlobalOverview();
  }
}

/** The line above the tabs that says the search is on, with how much it leaves, and a way out. */
function updateSearchNotice() {
  const notice = $("searchNotice");
  if (!notice) return;
  const q = allSearch();
  if (!q) {
    notice.hidden = true;
    notice.innerHTML = "";
    return;
  }
  ensureValueMatches();
  const visible = visibleEndpoints();
  const matching = [...visible].filter(([key, ep]) => matchesSearch(key, ep)).length;
  notice.hidden = false;
  notice.innerHTML = `<span>🔍 Showing results for “${escText(q)}”: ${matching} of ${visible.size} endpoint${visible.size === 1 ? "" : "s"} match.
    Values and Dates match the text of values, field names and places.</span>
    <button class="btn btn-sm" data-clear-search>Clear search</button>`;
}

function clearSearch() {
  $filter.value = "";
  state.textFilter = "";
  renderEndpointList();
  scheduleValueSearch();
  refreshAllEndpointsSearch();
}

function applyGlobalKeys() {
  const chosen = [...$detail.querySelectorAll("[data-global-key]:checked")];
  if (chosen.length === 0) {
    showToast("No field names selected");
    return;
  }
  for (const box of chosen) {
    const i = Number(box.dataset.globalKey);
    setKeyRule(state.sensitiveRules, globalKeys[i].key, $detail.querySelector(`[data-global-category="${i}"]`).dataset.current);
    globalPicks.checked.delete(globalKeys[i].key);
    globalPicks.category.delete(globalKeys[i].key);
  }
  sensitiveRulesChanged();
  showToast(`Marked ${chosen.length} field name${chosen.length === 1 ? "" : "s"} everywhere`);
}

function openGlobalEndpoint(row) {
  state.detailTab = "overview";
  selectEndpoint(row.dataset.globalOpen);
}

$detail.addEventListener("click", (e) => {
  if (!e.target.closest("#globalOverview")) return;
  const row = e.target.closest("[data-global-open]");
  const domain = e.target.closest("[data-domain-action]");
  if (domain) {
    if (domain.dataset.domainAction === "hide") hideServer(domain.dataset.server);
    else restoreServer(domain.dataset.server);
  } else if (row) openGlobalEndpoint(row);
  else if (e.target.closest("[data-global-apply]")) applyGlobalKeys();
});

$detail.addEventListener("click", (e) => {
  if (e.target.closest("[data-clear-search]")) clearSearch();
  else if (e.target.closest("[data-review-home]")) showGlobalOverview();
});

$detail.addEventListener("keydown", (e) => {
  const row = e.target.closest("[data-global-open]");
  if (!row || (e.key !== "Enter" && e.key !== " ")) return;
  e.preventDefault();
  openGlobalEndpoint(row);
});

$detail.addEventListener("change", (e) => {
  if (e.target.matches("[data-global-all]")) {
    $detail.querySelectorAll("[data-global-key]").forEach(box => {
      box.checked = e.target.checked;
      if (box.checked) globalPicks.checked.add(box.dataset.name);
      else globalPicks.checked.delete(box.dataset.name);
    });
  } else if (e.target.matches("[data-global-key]")) {
    if (e.target.checked) globalPicks.checked.add(e.target.dataset.name);
    else globalPicks.checked.delete(e.target.dataset.name);
  } else if (e.target.matches("[data-hide-public]")) {
    state.hidePublic = e.target.checked;
    visibilityChanged();
  }
});

function hideOverviewValue(index) {
  const panel = $(`overviewValue_${index}`);
  panel.hidden = true;
  panel.querySelector("pre").textContent = "";
  const button = $detail.querySelector(`[data-overview-reveal="${index}"]`);
  button.textContent = "👁";
  button.setAttribute("aria-expanded", "false");
  button.title = "Show captured value";
  button.setAttribute("aria-label", button.title);
  overviewValueStates.delete(index);
}

function showOverviewValue(index, position) {
  const field = overviewFields[index];
  let cursor = overviewValueStates.get(index);
  if (!cursor || position < cursor.position) {
    cursor = { iterator: overviewValues(state.endpoints.get(field.endpointKey), field, state.sensitiveRules), position: -1 };
    overviewValueStates.set(index, cursor);
  }
  while (cursor.position < position) {
    cursor.value = cursor.iterator.next().value;
    cursor.position++;
  }
  const panel = $(`overviewValue_${index}`);
  panel.querySelector("pre").textContent = JSON.stringify(cursor.value, null, 2);
  panel.querySelector(".overview-source").textContent = `${position + 1} / ${field.count}`;
  panel.querySelector('[data-overview-page="-1"]').disabled = position === 0;
  panel.querySelector('[data-overview-page="1"]').disabled = position === field.count - 1;
  panel.hidden = false;
  const button = $detail.querySelector(`[data-overview-reveal="${index}"]`);
  button.textContent = "🙈";
  button.setAttribute("aria-expanded", "true");
  button.title = "Hide captured value";
  button.setAttribute("aria-label", button.title);
}

function hideOverviewValues() {
  for (const index of overviewValueStates.keys()) hideOverviewValue(index);
}

function renderDetail(key) {
  const ep = state.endpoints.get(key);
  if (!ep) return;

  let html = "";

  closeSensitivePicker();
  if (valuesView.endpointKey !== key) {
    valuesView.endpointKey = key;
    valuesView.page = 0;
    valuesView.selected.clear();
    valuesView.revealed.clear();
  }
  const latestSnap = ep.snapshots[ep.snapshots.length - 1];

  // Header with Edit & Resend
  html += `<div class="detail-header">
    <button class="btn btn-sm" data-review-home title="Return to the review across all endpoints">‹ All endpoints</button>
    <span class="method-badge ${ep.method}" style="font-size:13px">${ep.method.toUpperCase()}</span>
    <span class="detail-path">${escHtml(ep.path)}</span>
    <button class="btn btn-send btn-sm" id="btnEditResend" title="Edit and resend this request" style="margin-left:auto">✎ Edit &amp; Resend</button>
  </div>
  <div class="detail-tabs" role="tablist" aria-label="Endpoint details">
    ${[["overview", "Overview"], ["values", "Values"], ["dates", "Dates"], ["headers", "Headers"], ["payload", "Payload"], ["response", "Response"], ["schema", "Schema"]].map(([tab, label]) =>
      `<button class="detail-tab" role="tab" id="detailTab_${tab}" data-detail-tab="${tab}" aria-controls="detailSections">${label}</button>`).join("")}
  </div>
  <div class="sens-hint">🏷 Click a value in the query parameters, request body or responses to mark it as sensitive and pick its kind.</div>
  <div id="detailSections" role="tabpanel">
  <p id="detailTabEmpty" hidden>No captured data for this tab.</p>`;

  html += renderOverview(ep, key);
  html += `<div class="detail-section" data-detail-tabs="values" id="valuesTab"></div>
  <div class="detail-section" data-detail-tabs="dates" id="datesTab"></div>`;

  // Server
  html += `<div class="detail-section" data-detail-tabs="headers">
    <div class="detail-section-title">Server</div>
    <code style="color:var(--info)">${escHtml(ep.baseUrl)}</code>
    <span style="color:var(--text-muted); margin-left:8px">(${ep.hitCount} requests observed)</span>
    ${latestSnap ? `<div class="detail-url">${urlHtml(latestSnap.url, key)}</div>
      <span class="response-status s${String(latestSnap.responseStatus)[0]}xx">${escHtml(String(latestSnap.responseStatus))}</span>
      <span style="color:var(--text-muted)">${latestSnap.timestamp ? escHtml(new Date(latestSnap.timestamp).toLocaleString()) : ""}
      ${latestSnap.responseSize != null ? ` · ${formatBytes(latestSnap.responseSize)}` : ""}</span>` : ""}
  </div>`;

  html += renderHeaders(latestSnap);

  // Auth
  if (ep.authScheme) {
    html += `<div class="detail-section" data-detail-tabs="headers schema">
      <div class="detail-section-title">Authentication</div>
      <div class="schema-block">${escHtml(JSON.stringify(ep.authScheme, null, 2))}</div>
    </div>`;
  }

  // Path parameters
  if (ep.pathParams.length > 0) {
    html += `<div class="detail-section" data-detail-tabs="payload schema">
      <div class="detail-section-title">Path Parameters</div>
      <table class="param-table">
        <tr><th>Name</th><th>Type</th><th>Example</th></tr>
        ${ep.pathParams.map(p => `
          <tr>
            <td style="color:var(--accent)">{${escHtml(p.name)}}</td>
            <td>${escHtml(p.schema?.type || "string")}</td>
            <td style="color:var(--text-secondary)">${escHtml(p.example || "")}</td>
          </tr>
        `).join("")}
      </table>
    </div>`;
  }

  // Query parameters
  if (ep.queryParams.length > 0) {
    html += `<div class="detail-section" data-detail-tabs="payload">
      <div class="detail-section-title">Query Parameters</div>
      <table class="param-table">
        <tr><th>Name</th><th>Type</th></tr>
        ${ep.queryParams.map(p => `
          <tr>
            <td style="color:var(--info)">${escHtml(p.name)}</td>
            <td>${escHtml(p.schema?.type || "string")}</td>
          </tr>
        `).join("")}
      </table>`;
    // Latest values, with URLs inside values (ReturnUrl) expanded; click to mark
    const latest = ep.snapshots[ep.snapshots.length - 1];
    const query = latest ? urlParams(latest.url) : {};
    if (Object.keys(query).length > 0) {
      html += `<div class="schema-block json-tree" style="margin-top:6px" ${treeAttrs("query", key, true)}>${jsonTreeHtml(query, "", "", 0, fieldRulesFor(state.sensitiveRules, "query", key))}</div>`;
    }
    html += `</div>`;
  }

  // Request body — tabbed: Body (default) | Schema
  const hasRequestBody = ep.snapshots.some(s => s.body);
  const hasRequestSchema = ep.requestSchema && Object.keys(ep.requestSchema).length > 0;
  if (hasRequestBody || hasRequestSchema) {
    html += `<div class="detail-section" data-detail-tabs="payload schema">
      <div class="detail-section-title">Request Body</div>
      <div class="resp-tabs" data-status="reqBody" style="display:flex;gap:0;margin-bottom:4px">
        <button class="resp-tab active" data-status="reqBody" data-view="body" style="padding:2px 10px;font-size:9px;border:1px solid var(--border);border-radius:3px 0 0 3px;background:var(--accent-glow);color:var(--accent);cursor:pointer;font-family:var(--mono)">Body</button>
        <button class="resp-tab" data-status="reqBody" data-view="schema" style="padding:2px 10px;font-size:9px;border:1px solid var(--border);border-left:0;border-radius:0 3px 3px 0;background:var(--bg-card);color:var(--text-muted);cursor:pointer;font-family:var(--mono)">Schema</button>
        ${copyButtonHtml("reqBody")}
      </div>
      <div class="resp-search-bar" id="respSearch_reqBody" style="margin-bottom:4px;display:flex;gap:4px;align-items:center">
        <input type="text" class="resp-search-input" data-status="reqBody" placeholder="Search in request body..." spellcheck="false"
          style="flex:1;padding:3px 8px;font-size:10px;font-family:var(--mono);background:var(--bg-secondary);border:1px solid var(--border);border-radius:3px;color:var(--text-primary);outline:none">
        <button class="search-nav-btn" data-dir="prev" data-status="reqBody" title="Previous (Shift+Enter)">▲</button>
        <button class="search-nav-btn" data-dir="next" data-status="reqBody" title="Next (Enter)">▼</button>
        <span class="resp-search-count" id="respSearchCount_reqBody" style="font-size:9px;color:var(--text-muted);font-family:var(--mono);min-width:50px"></span>
      </div>
      <div class="schema-block" style="margin-top:0" id="respBody_reqBody"></div>`;

    if (hasRequestSchema) {
      html += `<div class="schema-block" style="margin-top:0;display:none" id="respSchema_reqBody">${schemaHtml(ep.requestSchema, key, "request")}</div>`;
    } else {
      html += `<div class="schema-block" style="margin-top:0;display:none" id="respSchema_reqBody" data-empty="1"><span style="color:var(--text-muted)">No schema inferred</span></div>`;
    }

    html += `</div>`;
  }

  // Responses — tabbed: Body (default) | Schema
  const statusCodes = Object.keys(ep.responses).sort();
  if (statusCodes.length > 0) {
    html += `<div class="detail-section" data-detail-tabs="response schema">
      <div class="detail-section-title">Responses</div>`;

    for (const status of statusCodes) {
      const resp = ep.responses[status];
      const cls = `s${status[0]}xx`;
      html += `<div style="margin-bottom:12px">
        <span class="response-status ${cls}">${status}</span>
        <span style="color:var(--text-muted)">×${resp.count}</span>
        <div class="resp-tabs" data-status="${status}" style="display:flex;gap:0;margin-top:6px;margin-bottom:4px">
          <button class="resp-tab active" data-status="${status}" data-view="body" style="padding:2px 10px;font-size:9px;border:1px solid var(--border);border-radius:3px 0 0 3px;background:var(--accent-glow);color:var(--accent);cursor:pointer;font-family:var(--mono)">Body</button>
          <button class="resp-tab" data-status="${status}" data-view="schema" style="padding:2px 10px;font-size:9px;border:1px solid var(--border);border-left:0;border-radius:0 3px 3px 0;background:var(--bg-card);color:var(--text-muted);cursor:pointer;font-family:var(--mono)">Schema</button>
          ${copyButtonHtml(status)}
        </div>
        <div class="resp-search-bar" id="respSearch_${status}" style="margin-bottom:4px;display:flex;gap:4px;align-items:center">
          <input type="text" class="resp-search-input" data-status="${status}" placeholder="Search in response..." spellcheck="false"
            style="flex:1;padding:3px 8px;font-size:10px;font-family:var(--mono);background:var(--bg-secondary);border:1px solid var(--border);border-radius:3px;color:var(--text-primary);outline:none">
          <button class="search-nav-btn" data-dir="prev" data-status="${status}" title="Previous (Shift+Enter)">▲</button>
          <button class="search-nav-btn" data-dir="next" data-status="${status}" title="Next (Enter)">▼</button>
          <span class="resp-search-count" id="respSearchCount_${status}" style="font-size:9px;color:var(--text-muted);font-family:var(--mono);min-width:50px"></span>
        </div>
        <div class="schema-block" style="margin-top:0" id="respBody_${status}"></div>`;

      if (resp.schema && Object.keys(resp.schema).length > 0) {
        html += `<div class="schema-block" style="margin-top:0;display:none" id="respSchema_${status}">${schemaHtml(resp.schema, key, "response")}</div>`;
      } else {
        html += `<div class="schema-block" style="margin-top:0;display:none" id="respSchema_${status}" data-empty="1"><span style="color:var(--text-muted)">No schema inferred</span></div>`;
      }

      html += `</div>`;
    }
    html += `</div>`;
  }

  // ── Request Log (collapsible) ──
  if (ep.snapshots.length > 0) {
    // Reverse: newest first
    const snaps = [...ep.snapshots].reverse();

    html += `<div class="detail-section" data-detail-tabs="overview">
      <div class="detail-section-title" style="cursor:pointer" id="reqLogToggle">
        <span>Request Log (${snaps.length})</span>
        <span style="font-size:9px; color:var(--accent)">${state.logExpanded ? "▾ click to collapse" : "▸ click to expand"}</span>
      </div>
      <div id="reqLogContent" style="display:${state.logExpanded ? "block" : "none"}">
        <table class="param-table" style="font-size:10px">
          <tr>
            <th style="width:70px">Time</th>
            <th style="width:50px">Status</th>
            <th>URL</th>
            <th style="width:55px">Size</th>
            <th style="width:32px"></th>
          </tr>`;

    snaps.forEach((snap, idx) => {
      const time = snap.timestamp ? formatTime(snap.timestamp) : "—";
      const status = snap.responseStatus || "—";
      const statusCls = status !== "—" ? `s${String(status)[0]}xx` : "";
      const size = snap.responseSize ? formatBytes(snap.responseSize) : "—";
      // Shorten URL: just show pathname + query
      let shortUrl = snap.url;
      try { const u = new URL(snap.url); shortUrl = u.pathname + u.search; } catch {}

      html += `
        <tr class="log-row" data-snap-idx="${idx}" style="cursor:pointer">
          <td style="color:var(--text-muted);white-space:nowrap">${time}</td>
          <td><span class="response-status ${statusCls}" style="margin:0;font-size:10px;padding:0 5px">${status}</span></td>
          <td style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text-secondary)">${urlHtml(snap.url, key, shortUrl)}</td>
          <td style="color:var(--text-muted)">${size}</td>
          <td><button class="sample-url-replay log-replay-btn" data-snap-idx="${idx}" title="Open in composer">✎</button></td>
        </tr>
        <tr class="log-expand-row" id="logExpand_${idx}" style="display:${state.logExpandedRows.has(idx) ? "table-row" : "none"}">
          <td colspan="5" style="padding:0">
            <div style="margin:4px 0 8px">
              <div class="log-view-tabs" data-idx="${idx}" style="display:flex;gap:0;margin-bottom:4px">
                <button class="log-view-tab active" data-idx="${idx}" data-view="response" style="padding:2px 10px;font-size:9px;border:1px solid var(--border);border-radius:3px 0 0 3px;background:var(--accent-glow);color:var(--accent);cursor:pointer;font-family:var(--mono)">Response</button>
                <button class="log-view-tab" data-idx="${idx}" data-view="request" style="padding:2px 10px;font-size:9px;border:1px solid var(--border);border-left:0;border-radius:0 3px 3px 0;background:var(--bg-card);color:var(--text-muted);cursor:pointer;font-family:var(--mono)">Request</button>
              </div>
              ${searchBarHtml("logSearch_" + idx, "Search...")}
              <div class="schema-block" style="max-height:250px;font-size:10px;border-radius:3px" id="logBody_${idx}"></div>
              <div class="schema-block" style="max-height:250px;font-size:10px;border-radius:3px;display:none" id="logReq_${idx}"></div>
            </div>
          </td>
        </tr>`;
    });

    html += `</table></div></div>`;
  }

  // Sample URLs (compact fallback)
  if (ep.sampleUrls.length > 0 && ep.snapshots.length === 0) {
    html += `<div class="detail-section" data-detail-tabs="headers">
      <div class="detail-section-title">Sample URLs</div>
      <div class="schema-block" style="font-size:10px; padding:8px 12px">`;
    for (const sUrl of ep.sampleUrls) {
      html += `<div class="sample-url-row">
        <span class="sample-url-text" style="color:var(--text-secondary)">${urlHtml(sUrl, key)}</span>
        <button class="sample-url-replay" data-url="${escAttr(sUrl)}" title="Open in composer">▶ Replay</button>
      </div>`;
    }
    html += `</div></div>`;
  }

  html += renderSensitiveRulesList(key) + "</div>";
  $detail.innerHTML = html;
  bindUniversalSearch($detail, "headersSearch", () => $("headersContent"));

  // ── Populate response body panels (latest snapshot for each status) ──
  for (const status of Object.keys(ep.responses)) {
    const bodyEl = $detail.querySelector(`#respBody_${status}`);
    if (bodyEl) {
      const snap = [...ep.snapshots].reverse().find(s => String(s.responseStatus) === status);
      if (snap?.responseBody) {
        let parsed;
        try { parsed = JSON.parse(snap.responseBody); } catch { parsed = undefined; }
        if (parsed === undefined) bodyEl.textContent = snap.responseBody;
        else fillTree(bodyEl, parsed, "response", key);
      } else {
        bodyEl.innerHTML = '<span style="color:var(--text-muted)">Response body not yet captured (will appear on next request)</span>';
        bodyEl.dataset.empty = "1";
      }
    }
  }

  // ── Populate request body panel (latest snapshot with a body) ──
  const reqBodyEl = $detail.querySelector("#respBody_reqBody");
  if (reqBodyEl) {
    const snapWithBody = [...ep.snapshots].reverse().find(s => s.body);
    if (snapWithBody?.body) {
      const request = parseRequestBody(snapWithBody);
      if ("json" in request) fillTree(reqBodyEl, request.json, "request", key);
      else if (request.form) fillTree(reqBodyEl, request.form, "request", key, true);
      else reqBodyEl.textContent = snapWithBody.body;
    } else {
      reqBodyEl.innerHTML = '<span style="color:var(--text-muted)">No request body captured</span>';
      reqBodyEl.dataset.empty = "1";
    }
  }

  // ── Bind: Response Body/Schema tab switching ──
  $detail.querySelectorAll(".resp-tab").forEach(tab => {
    tab.addEventListener("click", () => {
      const status = tab.dataset.status;
      const view = tab.dataset.view;
      const bodyEl = $detail.querySelector(`#respBody_${status}`);
      const schemaEl = $detail.querySelector(`#respSchema_${status}`);
      const tabs = $detail.querySelectorAll(`.resp-tab[data-status="${status}"]`);

      tabs.forEach(t => {
        const isActive = t.dataset.view === view;
        t.style.background = isActive ? "var(--accent-glow)" : "var(--bg-card)";
        t.style.color = isActive ? "var(--accent)" : "var(--text-muted)";
        t.classList.toggle("active", isActive);
      });

      if (view === "schema" && bodyEl) concealValues(bodyEl);
      if (bodyEl) bodyEl.style.display = view === "body" ? "block" : "none";
      if (schemaEl) schemaEl.style.display = view === "schema" ? "block" : "none";

      // Clear search when switching tabs (resets highlights on both panels)
      const input = $detail.querySelector(`.resp-search-input[data-status="${status}"]`);
      if (input && input.value) {
        input.value = "";
        // Restore both panels
        [bodyEl, schemaEl].forEach(el => {
          if (el) searchHighlight(el, null, "");
        });
        const countEl = $detail.querySelector(`#respSearchCount_${status}`);
        if (countEl) countEl.textContent = "";
      }
    });
  });

  // ── Bind: Search in body/schema (request + response) with navigation ──
  $detail.querySelectorAll(".resp-search-input").forEach(input => {
    const status = input.dataset.status;

    // Dynamic target: whichever panel (body or schema) is currently visible
    const getActivePanel = () => {
      const bodyEl = $detail.querySelector(`#respBody_${status}`);
      const schemaEl = $detail.querySelector(`#respSchema_${status}`);
      if (bodyEl && bodyEl.style.display !== "none") return bodyEl;
      if (schemaEl && schemaEl.style.display !== "none") return schemaEl;
      return bodyEl; // fallback
    };

    const countEl = $detail.querySelector(`#respSearchCount_${status}`);

    input.addEventListener("input", () => {
      const query = input.value.trim();
      const target = getActivePanel();
      if (target) {
        target._searchIdx = 0;
        searchHighlight(target, countEl, query);
      }
    });

    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        const query = input.value.trim();
        const target = getActivePanel();
        if (query && target) searchNav(target, countEl, query, e.shiftKey ? "prev" : "next");
      }
    });
  });

  // Bind ▲/▼ nav buttons
  $detail.querySelectorAll(".search-nav-btn[data-status]").forEach(btn => {
    btn.addEventListener("click", () => {
      const status = btn.dataset.status;
      const input = $detail.querySelector(`.resp-search-input[data-status="${status}"]`);
      const countEl = $detail.querySelector(`#respSearchCount_${status}`);
      const bodyEl = $detail.querySelector(`#respBody_${status}`);
      const schemaEl = $detail.querySelector(`#respSchema_${status}`);
      const target = (bodyEl && bodyEl.style.display !== "none") ? bodyEl
                   : (schemaEl && schemaEl.style.display !== "none") ? schemaEl : bodyEl;
      const query = input?.value.trim();
      if (query) searchNav(target, countEl, query, btn.dataset.dir);
    });
  });

  // ── Bind: Request Log toggle ──
  const logToggle = $detail.querySelector("#reqLogToggle");
  const logContent = $detail.querySelector("#reqLogContent");
  if (logToggle && logContent) {
    logToggle.addEventListener("click", () => {
      state.logExpanded = !state.logExpanded;
      logContent.style.display = state.logExpanded ? "block" : "none";
      logToggle.querySelector("span:last-child").textContent =
        state.logExpanded ? "▾ click to collapse" : "▸ click to expand";
    });
  }

  // ── Populate expanded log row content (both request & response) ──
  const snapsReversed = [...ep.snapshots].reverse();
  snapsReversed.forEach((snap, idx) => {
    // Response body
    const bodyEl = $detail.querySelector(`#logBody_${idx}`);
    if (bodyEl) {
      if (snap.responseBody) {
        let parsed;
        try { parsed = JSON.parse(snap.responseBody); } catch { /* plain text */ }
        if (parsed === undefined) bodyEl.textContent = snap.responseBody;
        else fillTree(bodyEl, parsed, "response", key);
      } else {
        bodyEl.innerHTML = '<span style="color:var(--text-muted)">No response body captured</span>';
      }
    }

    // Request content (headers + body)
    const reqEl = $detail.querySelector(`#logReq_${idx}`);
    if (reqEl) {
      reqEl.innerHTML = `${escHtml(snap.method)} ${urlHtml(snap.url, key)}\n\n`;
      if (snap.headers?.length > 0) {
        reqEl.innerHTML += `<table class="param-table">${snap.headers.map(h =>
          `<tr><td>${escHtml(h.name)}</td><td>${headerValueHtml(h)}</td></tr>`).join("")}</table>`;
      }
      if (snap.body) {
        const body = document.createElement("div");
        const request = parseRequestBody(snap);
        if ("json" in request) fillTree(body, request.json, "request", key);
        else if (request.form) fillTree(body, request.form, "request", key, true);
        else body.textContent = snap.body;
        reqEl.appendChild(body);
      }
    }
  });

  // ── Bind: Log view tab switching (Request/Response) ──
  $detail.querySelectorAll(".log-view-tab").forEach(tab => {
    tab.addEventListener("click", (e) => {
      e.stopPropagation();
      const idx = tab.dataset.idx;
      const view = tab.dataset.view;
      const bodyEl = $detail.querySelector(`#logBody_${idx}`);
      const reqEl = $detail.querySelector(`#logReq_${idx}`);
      const tabs = $detail.querySelectorAll(`.log-view-tab[data-idx="${idx}"]`);

      const leaving = view === "request" ? bodyEl : reqEl;
      if (leaving) concealValues(leaving);

      tabs.forEach(t => {
        const isActive = t.dataset.view === view;
        t.style.background = isActive ? "var(--accent-glow)" : "var(--bg-card)";
        t.style.color = isActive ? "var(--accent)" : "var(--text-muted)";
        t.classList.toggle("active", isActive);
      });

      if (bodyEl) bodyEl.style.display = view === "response" ? "block" : "none";
      if (reqEl) reqEl.style.display = view === "request" ? "block" : "none";
    });
  });

  // ── Bind: Log row click → expand/collapse response body ──
  $detail.querySelectorAll(".log-row").forEach(row => {
    row.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;

      const idx = parseInt(row.dataset.snapIdx);
      const expandRow = $detail.querySelector(`#logExpand_${idx}`);
      if (!expandRow) return;

      const isVisible = expandRow.style.display !== "none";
      expandRow.style.display = isVisible ? "none" : "table-row";

      // Track in state
      if (isVisible) {
        state.logExpandedRows.delete(idx);
      } else {
        state.logExpandedRows.add(idx);
      }
    });
  });

  // ── Bind: Log replay buttons → open in composer ──
  $detail.querySelectorAll(".log-replay-btn").forEach(btn => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const snap = snapsReversed[btn.dataset.snapIdx];
      if (snap) openComposer(snap);
    });
  });

  // ── Bind: Log search bars (search active Response/Request panel) ──
  snapsReversed.forEach((_, idx) => {
    const searchId = `logSearch_${idx}`;
    const expandRow = $detail.querySelector(`#logExpand_${idx}`);
    if (!expandRow) return;
    bindUniversalSearch(expandRow, searchId, () => {
      const bodyEl = $detail.querySelector(`#logBody_${idx}`);
      const reqEl = $detail.querySelector(`#logReq_${idx}`);
      if (bodyEl && bodyEl.style.display !== "none") return bodyEl;
      if (reqEl && reqEl.style.display !== "none") return reqEl;
      return bodyEl;
    });
  });

  // Bind Edit & Resend button (uses most recent snapshot)
  const btnEdit = $detail.querySelector("#btnEditResend");
  if (btnEdit) {
    btnEdit.addEventListener("click", () => {
      const snap = ep.snapshots[ep.snapshots.length - 1];
      if (snap) {
        openComposer(snap);
      } else {
        openComposer({
          url: ep.sampleUrls[0] || ep.baseUrl + ep.path,
          method: ep.method.toUpperCase(),
          headers: [],
          body: null
        });
      }
    });
  }

  bindDetailTabs();
  selectDetailTab(state.detailTab);

  // Bind replay buttons on sample URLs (fallback section)
  $detail.querySelectorAll(".sample-url-replay:not(.log-replay-btn)").forEach(btn => {
    btn.addEventListener("click", () => {
      const targetUrl = btn.dataset.url;
      // Find the snapshot matching this URL, or build one
      const snap = ep.snapshots.find(s => s.url === targetUrl)
        || ep.snapshots[ep.snapshots.length - 1];
      openComposer({
        url: targetUrl,
        method: (snap?.method || ep.method).toUpperCase(),
        headers: snap?.headers || [],
        body: snap?.body || null
      });
    });
  });
}

function bindDetailTabs() {
  $detail.querySelectorAll(".detail-tab").forEach(button => {
    button.addEventListener("click", () => selectDetailTab(button.dataset.detailTab));
    button.addEventListener("keydown", (e) => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
      e.preventDefault();
      const buttons = [...$detail.querySelectorAll(".detail-tab")];
      const index = buttons.indexOf(button);
      const next = e.key === "Home" ? 0 : e.key === "End" ? buttons.length - 1
        : (index + (e.key === "ArrowRight" ? 1 : -1) + buttons.length) % buttons.length;
      buttons[next].click();
      buttons[next].focus();
    });
  });
}

/** Switch the single detail view without duplicating body or schema renderers. */
function selectDetailTab(tab) {
  const changed = state.detailTab !== tab;
  state.detailTab = tab;
  $detail.dataset.activeTab = tab;
  $detail.querySelector(".sens-hint").hidden = tab === "overview" || tab === "values" || tab === "dates";
  $detail.querySelectorAll(".detail-tab").forEach(button => {
    const active = button.dataset.detailTab === tab;
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
  });
  $("detailSections").setAttribute("aria-labelledby", `detailTab_${tab}`);
  let visibleContent = false;
  $detail.querySelectorAll("#detailSections > .detail-section").forEach(section => {
    const tabs = (section.dataset.detailTabs || "overview").split(" ");
    section.hidden = !tabs.includes(tab);
    if (!section.hidden && !section.hasAttribute("data-marks")) visibleContent = true;
  });
  $("detailTabEmpty").hidden = visibleContent;
  const headers = $detail.querySelector("details[data-detail-tabs]");
  if (tab === "headers" && headers) headers.open = true;

  // Schema reuses the same panels and Copy/Search controls as Body | Schema.
  $detail.querySelectorAll(`.resp-tab[data-view="${tab === "schema" ? "schema" : "body"}"]`).forEach(button => button.click());
  if (changed) {
    hideOverviewValues();
    valuesView.revealed.clear();
    concealValues($detail);
    $detail.scrollTop = 0;
  }
  if (tab === "values") renderValuesTab();
  if (tab === "dates") renderDatesTab();
}

// ═══════════════════════════════════════════════════════════════════
// Composer (Edit & Resend)
// ═══════════════════════════════════════════════════════════════════

const SKIP_HEADERS = new Set([
  "host", "connection", "content-length", "accept-encoding",
  "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
  "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
  "upgrade-insecure-requests", ":method", ":authority",
  ":scheme", ":path"
]);

/**
 * Open the composer pre-filled with a request snapshot.
 */
function openComposer(snapshot) {
  $composerMethod.value = snapshot.method;
  $composerUrl.value = snapshot.url;

  // Format headers (skip browser-internal ones)
  const headerLines = (snapshot.headers || [])
    .filter(h => !SKIP_HEADERS.has(h.name.toLowerCase()))
    .map(h => `${h.name}: ${h.value}`);
  $composerHeaders.value = headerLines.join("\n");

  // Body — pre-fill and pretty-print if JSON
  let bodyText = snapshot.body || "";
  if (bodyText) {
    try { bodyText = JSON.stringify(JSON.parse(bodyText), null, 2); } catch { /* keep raw */ }
  }
  $composerBody.value = bodyText;

  // Show last known response as reference, or default message
  if (snapshot.responseBody) {
    const statusClass = snapshot.responseStatus ? `s${String(snapshot.responseStatus)[0]}xx` : "";
    $composerRespStatus.innerHTML = `
      <span class="response-status ${statusClass}">${snapshot.responseStatus || "?"}</span>
      <span style="color:var(--text-muted);font-size:10px">Last captured response</span>
    `;

    let lastBody = snapshot.responseBody;
    try { lastBody = JSON.stringify(JSON.parse(lastBody), null, 2); } catch { /* keep raw */ }
    $composerRespPre.textContent = lastBody;
  } else {
    $composerRespStatus.innerHTML = '<span style="color:var(--text-muted)">Hit Send to see the response</span>';
    $composerRespPre.textContent = "";
  }
  $composerTime.textContent = "";

  // Auto-switch to Body tab if there's a body, otherwise Headers
  switchComposerTab(bodyText ? "body" : "headers");

  $overlay.classList.add("open");
}

function closeComposer() {
  $overlay.classList.remove("open");
}

// Close button
$("composerClose").addEventListener("click", closeComposer);

// Close on overlay click (outside composer)
$overlay.addEventListener("click", (e) => {
  if (e.target === $overlay) closeComposer();
});

// Close on Escape
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && $overlay.classList.contains("open")) closeComposer();
});

// Tab switching
$("composerReqTabs").addEventListener("click", (e) => {
  const tab = e.target.closest(".composer-tab");
  if (!tab) return;
  switchComposerTab(tab.dataset.tab);
});

function switchComposerTab(tabName) {
  document.querySelectorAll("#composerReqTabs .composer-tab").forEach(t => {
    t.classList.toggle("active", t.dataset.tab === tabName);
  });
  $composerHeaders.classList.toggle("hidden", tabName !== "headers");
  $composerBody.classList.toggle("hidden", tabName !== "body");
}

// ─── Composer Search Bars ───────────────────────────────────────

// Request search (textarea mode) — searches whichever textarea is active
(function initComposerSearch() {
  const getActiveTextarea = () => {
    return $composerHeaders.classList.contains("hidden") ? $composerBody : $composerHeaders;
  };

  // Request search toggle + binding
  const reqToggle = document.querySelector('.search-toggle-btn[data-target="composerReqSearch"]');
  const reqBar = $("composerReqSearch");
  if (reqToggle && reqBar) {
    const reqInput = reqBar.querySelector(".universal-search-input");
    const reqCount = reqBar.querySelector(".universal-search-count");

    reqToggle.addEventListener("click", () => {
      const open = reqBar.style.display === "none";
      reqBar.style.display = open ? "flex" : "none";
      if (open) reqInput.focus();
      else { reqInput.value = ""; searchTextarea(getActiveTextarea(), reqCount, ""); }
    });

    reqInput.addEventListener("input", () => {
      searchTextarea(getActiveTextarea(), reqCount, reqInput.value.trim());
    });
    reqInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        if (reqInput.value.trim()) searchTextareaNav(getActiveTextarea(), reqCount, e.shiftKey ? "prev" : "next");
      }
    });
    reqBar.querySelectorAll(".search-nav-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        if (reqInput.value.trim()) searchTextareaNav(getActiveTextarea(), reqCount, btn.dataset.dir);
      });
    });
  }

  // Response search (HTML mode on <pre>)
  const respToggle = document.querySelector('.search-toggle-btn[data-target="composerRespSearch"]');
  const respBar = $("composerRespSearch");
  if (respToggle && respBar) {
    const respInput = respBar.querySelector(".universal-search-input");
    const respCount = respBar.querySelector(".universal-search-count");

    respToggle.addEventListener("click", () => {
      const open = respBar.style.display === "none";
      respBar.style.display = open ? "flex" : "none";
      if (open) respInput.focus();
      else { respInput.value = ""; searchHighlight($composerRespPre, respCount, ""); }
    });

    respInput.addEventListener("input", () => {
      $composerRespPre._searchIdx = 0;
      searchHighlight($composerRespPre, respCount, respInput.value.trim());
    });
    respInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        const q = respInput.value.trim();
        if (q) searchNav($composerRespPre, respCount, q, e.shiftKey ? "prev" : "next");
      }
    });
    respBar.querySelectorAll(".search-nav-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        const q = respInput.value.trim();
        if (q) searchNav($composerRespPre, respCount, q, btn.dataset.dir);
      });
    });
  }
})();

// ─── Send Request ────────────────────────────────────────────────

$("composerSend").addEventListener("click", sendComposerRequest);

// Ctrl+Enter to send
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && $overlay.classList.contains("open")) {
    sendComposerRequest();
  }
});

async function sendComposerRequest() {
  const method = $composerMethod.value;
  const url = $composerUrl.value.trim();

  if (!url) {
    showToast("URL is required");
    return;
  }

  // Parse headers from textarea (skip forbidden fetch headers + cookie which is handled by credentials)
  const FETCH_SKIP = new Set([
    ...SKIP_HEADERS,
    "cookie" // browser handles cookies via credentials: "include"
  ]);

  const headerObj = {};
  for (const line of $composerHeaders.value.split("\n")) {
    const idx = line.indexOf(":");
    if (idx > 0) {
      const name = line.slice(0, idx).trim();
      const value = line.slice(idx + 1).trim();
      if (name && !FETCH_SKIP.has(name.toLowerCase())) {
        headerObj[name] = value;
      }
    }
  }

  const body = $composerBody.value.trim() || null;
  const hasBody = body && !["GET", "HEAD", "OPTIONS"].includes(method);

  // Show loading state
  $composerRespStatus.innerHTML = '<span class="spinner"></span> <span style="color:var(--text-muted)">Sending in page context...</span>';
  $composerRespPre.textContent = "";
  $composerTime.textContent = "";

  const startTime = performance.now();

  // Build fetch options for the page context
  const fetchOpts = {
    method,
    headers: headerObj,
    credentials: "include" // ← THIS is the key: sends page cookies automatically
  };
  if (hasBody) {
    fetchOpts.body = body;
  }

  // Unique key for this request's result
  const rid = `__as_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

  // STEP 1: Inject fetch into the inspected page.
  // inspectedWindow.eval() can't return Promises (returns [object Object]).
  // So we store the result in a global and poll for it.
  const launchCode = `
    (function() {
      window["${rid}"] = { done: false };
      var opts = JSON.parse('${JSON.stringify(fetchOpts).replace(/\\/g, "\\\\").replace(/'/g, "\\'")}');
      fetch("${url.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}", opts)
        .then(function(resp) {
          var h = {};
          resp.headers.forEach(function(v, k) { h[k] = v; });
          return resp.text().then(function(t) {
            return { ok: true, status: resp.status, statusText: resp.statusText, headers: h, body: t };
          });
        })
        .catch(function(e) {
          return { ok: false, error: e.message || "Network error" };
        })
        .then(function(data) {
          window["${rid}"] = { done: true, result: JSON.stringify(data) };
        });
      return "ok";
    })()
  `;

  chrome.devtools.inspectedWindow.eval(launchCode, (launchResult, launchErr) => {
    if (launchErr) {
      $composerRespStatus.innerHTML = `<span class="response-status s5xx">Eval Error</span>`;
      $composerRespPre.textContent = JSON.stringify(launchErr, null, 2);
      return;
    }

    // STEP 2: Poll for the result
    let waited = 0;
    const poll = setInterval(() => {
      waited += 150;

      if (waited > 30000) {
        clearInterval(poll);
        $composerRespStatus.innerHTML = `<span class="response-status s5xx">Timeout</span>`;
        $composerRespPre.textContent = "Request timed out after 30 seconds";
        chrome.devtools.inspectedWindow.eval(`delete window["${rid}"]`);
        return;
      }

      const checkCode = `(function() {
        var r = window["${rid}"];
        if (r && r.done) { var s = r.result; delete window["${rid}"]; return s; }
        return "__PENDING__";
      })()`;

      chrome.devtools.inspectedWindow.eval(checkCode, (raw, checkErr) => {
        if (checkErr) {
          clearInterval(poll);
          $composerRespStatus.innerHTML = `<span class="response-status s5xx">Poll Error</span>`;
          $composerRespPre.textContent = JSON.stringify(checkErr, null, 2);
          return;
        }

        if (raw === "__PENDING__") return; // still waiting

        clearInterval(poll);

        const elapsed = Math.round(performance.now() - startTime);
        $composerTime.textContent = `${elapsed}ms`;

        let result;
        try {
          result = JSON.parse(raw);
        } catch (e) {
          $composerRespStatus.innerHTML = `<span class="response-status s5xx">Parse Error</span>`;
          $composerRespPre.textContent = `Could not parse result:\n${raw}\n\nError: ${e.message}`;
          return;
        }

        if (!result.ok) {
          $composerRespStatus.innerHTML = `<span class="response-status s5xx">Network Error</span>`;
          $composerRespPre.textContent = result.error || "Request failed";
          return;
        }

        // ── Render status ──
        const statusClass = `s${String(result.status)[0]}xx`;
        $composerRespStatus.innerHTML = `
          <span class="response-status ${statusClass}">${result.status} ${escHtml(result.statusText)}</span>
          <span style="color:var(--text-muted);font-size:10px">${elapsed}ms</span>
        `;

        // ── Render response ──
        let output = "";

        if (result.headers && Object.keys(result.headers).length > 0) {
          output += "── Response Headers ──\n";
          for (const [k, v] of Object.entries(result.headers)) {
            output += `${k}: ${v}\n`;
          }
          output += "\n── Body ──\n";
        }

        let bodyDisplay = result.body || "";
        try {
          bodyDisplay = JSON.stringify(JSON.parse(result.body), null, 2);
        } catch { /* keep raw */ }

        output += bodyDisplay;
        $composerRespPre.textContent = output;
      });
    }, 150);
  });
}

// ═══════════════════════════════════════════════════════════════════
// Controls
// ═══════════════════════════════════════════════════════════════════

$("btnPause").addEventListener("click", () => {
  state.capturing = !state.capturing;
  $("btnPause").textContent = state.capturing ? "⏸ Pause" : "▶ Resume";
  $statusDot.classList.toggle("paused", !state.capturing);
  $statusText.textContent = state.capturing ? "Listening..." : "Paused";
});

// ─── Import of an earlier export ─────────────────────────────────

$("btnImport").addEventListener("click", () => $("importFile").click());

$("importFile").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;

  let doc;
  try { doc = JSON.parse(await file.text()); } catch {
    showToast("Not a JSON file");
    return;
  }
  if (importKind(doc) === "marks") {
    importMarks(doc);
    return;
  }
  const problem = importProblem(doc);
  if (problem) {
    showToast(problem);
    return;
  }
  importOriginals(doc);
});

/** Add the requests of an original export through the normal capture pipeline; requests already present are skipped. */
function importOriginals(doc) {
  const { entries, skipped } = harEntriesFromOriginals(doc);
  const seen = new Set();
  for (const endpoint of state.endpoints.values()) {
    for (const s of endpoint.snapshots) seen.add(`${s.timestamp} ${s.method.toUpperCase()} ${s.url}`);
  }

  let imported = 0;
  for (const entry of entries) {
    const timestamp = Date.parse(entry.startedDateTime);
    const id = `${timestamp} ${entry.request.method.toUpperCase()} ${entry.request.url}`;
    if (seen.has(id)) continue;
    seen.add(id);
    state.requestCount++;
    processEntry(entry, timestamp);
    imported++;
  }
  const duplicates = entries.length - imported;
  updateStats();
  renderEndpointList();
  scheduleValueSearch();
  showToast(`Imported ${imported} request${imported === 1 ? "" : "s"}${duplicates ? `, ${duplicates} already present` : ""}${skipped ? `, ${skipped} unusable skipped` : ""}`);
}

$("btnClear").addEventListener("click", () => {
  globalPicks.checked.clear();
  globalPicks.category.clear();
  valuesView.folded.clear();
  valuesView.selected.clear();
  state.endpoints.clear();
  state.servers.clear();
  state.securitySchemes = {};
  state.requestCount = 0;
  state.selectedKey = null;
  state.detailTab = "overview";
  overviewFields = [];
  overviewValueStates.clear();
  state.hiddenServers.clear();
  state.shownServers.clear();
  state.logExpanded = false;
  state.logExpandedRows.clear();
  state.selectMode = false;
  state.selectedForExport.clear();
  state.collapsedServers.clear();
  state.endpointFlags.clear();
  state.activeFlagFilter.clear();
  $selectBar.classList.remove("visible");
  $("btnSelectExport").textContent = "☐ Select endpoints";
  updateSelectBar();
  closeSensitivePicker();
  updateStats();
  renderEndpointList();
  renderHiddenServersBar();
  renderFlagFilters();
  $detail.innerHTML = `<div class="detail-empty">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" style="width:48px;height:48px;opacity:0.3">
      <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/>
      <polyline points="13 2 13 9 20 9"/>
    </svg>
    <span>Data cleared — browse a site to discover APIs</span>
  </div>`;
  scheduleValueSearch();
  showToast("All data cleared");
});

function getSelectedEndpoints() {
  return new Map(
    [...visibleEndpoints()].filter(([key]) => state.selectedForExport.has(key))
  );
}

function downloadJson(data, filename) {
  const json = JSON.stringify(data, null, 2);
  const blob = new Blob([json], { type: "application/json" });
  const blobUrl = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = blobUrl;
  a.download = filename;
  a.style.display = "none";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
}

function today() {
  return new Date().toISOString().slice(0, 10);
}

/**
 * Download masked responses for the given endpoints.
 *
 * @param {Map<string, object>} endpoints
 * @param {string} name - File name without extension, e.g. "jnator-2026-01-31"
 * @returns {boolean} Whether a file was written
 */
function exportMaskedExamples(endpoints, name) {
  const doc = buildMaskedExamples(endpoints, {
    rules: state.sensitiveRules,
    compactArrays: $("optCompactArrays").checked,
    urlStructure: $("optUrlStructure").checked,
    linkIds: $("optLinkIds").checked
  });
  if (doc.examples.length === 0) {
    showToast("No responses captured for these endpoints");
    return false;
  }
  downloadJson(doc, `${name}.masked.json`);
  showToast(`Saved ${doc.examples.length} masked responses`);
  showExportWarning();
  return true;
}

/**
 * Download the original, unredacted requests and responses for the given
 * endpoints, in the same order as the masked file.
 *
 * @param {Map<string, object>} endpoints
 * @param {string} name - File name without extension
 * @returns {boolean} Whether a file was written
 */
function exportOriginals(endpoints, name) {
  const doc = buildOriginals(endpoints);
  if (doc.examples.length === 0) {
    showToast("No responses captured for these endpoints");
    return false;
  }
  downloadJson(doc, `${name}.original.json`);
  showToast(`Saved ${doc.examples.length} original requests and responses — real data, do not share`);
  return true;
}

/**
 * Download the API description (OpenAPI) for the given endpoints.
 * @returns {boolean} Whether a file was written
 */
function exportApiDescription(endpoints, name) {
  if (endpoints.size === 0) {
    showToast("No endpoints to export");
    return false;
  }
  const servers = {};
  for (const [, ep] of endpoints) {
    servers[ep.baseUrl] = state.servers.get(ep.baseUrl) || 1;
  }
  const spec = generateSpec({
    endpoints,
    servers,
    securitySchemes: state.securitySchemes,
    rules: state.sensitiveRules
  });
  const validation = validateSpec(spec);
  if (!validation.valid) {
    console.warn("[Jnator] Spec warnings:", validation.errors);
  }
  downloadJson(spec, `${name}.openapi.json`);
  showToast(`Saved the API description of ${endpoints.size} endpoint${endpoints.size === 1 ? "" : "s"}`);
  showExportWarning();
  return true;
}

// ─── Export dropdown ────────────────────────────────────────────

const $exportMenu = $("exportMenu");
const $exportMenuBtn = $("btnExportMenu");

function setExportMenu(open) {
  $exportMenu.classList.toggle("open", open);
  $exportMenuBtn.setAttribute("aria-expanded", String(open));
}

$exportMenuBtn.addEventListener("click", () => {
  setExportMenu(!$exportMenu.classList.contains("open"));
});

// Close on a format choice, not when adjusting masked-file options.
$exportMenu.addEventListener("click", (e) => {
  if (e.target.closest("button.menu-item:not(:disabled)")) setExportMenu(false);
}, true);

// An empty selection never falls back to exporting all traffic.
function exportTraffic(exportFn) {
  const selected = state.selectMode;
  const endpoints = selected ? getSelectedEndpoints() : visibleEndpoints();
  if (!endpoints.size) {
    showToast(selected ? "No endpoints selected" : "No non-hidden endpoints to export");
    return;
  }
  try {
    const saved = exportFn(endpoints, `jnator-${selected ? "selected-" : ""}${today()}`);
    if (saved && selected) toggleSelectMode(false);
  } catch (err) {
    console.error("[Jnator] Export failed:", err);
    showToast("Export failed — check console");
  }
}

$("btnExport").addEventListener("click", () => exportTraffic(exportApiDescription));
$("btnExportMasked").addEventListener("click", () => exportTraffic(exportMaskedExamples));
$("btnExportOriginals").addEventListener("click", () => exportTraffic(exportOriginals));
$("btnExportMarks").addEventListener("click", exportSensitiveRules);

document.addEventListener("click", (e) => {
  if (!e.target.closest("#exportMenuWrap")) setExportMenu(false);
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && $exportMenu.classList.contains("open")) setExportMenu(false);
});

// ═══════════════════════════════════════════════════════════════════
// Selection Mode (Selective Export)
// ═══════════════════════════════════════════════════════════════════

const $selectBar = $("selectBar");

function toggleSelectMode(on) {
  state.selectMode = on;
  if (!on) {
    state.selectedForExport.clear();
  }
  $selectBar.classList.toggle("visible", on);
  $("btnSelectExport").textContent = on ? "✕ Cancel selection" : "☐ Select endpoints";
  renderEndpointList();
  updateSelectBar();
}

/** Selection count in the selection bar, and the selection exports in the Export menu. */
function updateSelectBar() {
  const count = state.selectedForExport.size;
  $("selectCount").textContent = `${count} selected`;
  for (const id of ["btnExport", "btnExportMasked", "btnExportOriginals"]) {
    $(id).disabled = state.selectMode && count === 0;
  }
  $("selectionMenuHint").textContent = state.selectMode
    ? `Export: ${count} selected endpoint${count === 1 ? "" : "s"}`
    : "Export: all non-hidden endpoints";
}

$("btnSelectExport").addEventListener("click", () => {
  toggleSelectMode(!state.selectMode);
});

$("selectCancel").addEventListener("click", () => {
  toggleSelectMode(false);
});

$("selectAll").addEventListener("click", () => {
  const filtered = getFilteredEndpoints();
  for (const [key] of filtered) {
    state.selectedForExport.add(key);
  }
  renderEndpointList();
  updateSelectBar();
});

$("selectNone").addEventListener("click", () => {
  state.selectedForExport.clear();
  renderEndpointList();
  updateSelectBar();
});


// ═══════════════════════════════════════════════════════════════════
// Color Flag System (global floating picker — avoids overflow clipping)
// ═══════════════════════════════════════════════════════════════════

const $globalPicker = $("globalFlagPicker");
let _pickerKey = null;

function openFlagPicker(endpointKey, anchorEl) {
  closeFlagPicker();

  // Position picker next to the dot
  const rect = anchorEl.getBoundingClientRect();
  $globalPicker.style.left = `${rect.left - 20}px`;
  $globalPicker.style.top = `${rect.bottom + 4}px`;

  // Build picker content
  let html = "";
  for (const fc of FLAG_COLORS) {
    const ring = state.endpointFlags.get(endpointKey) === fc.id
      ? "border-color:rgba(255,255,255,0.5)" : "";
    html += `<span class="flag-picker-dot" data-color="${fc.id}" style="background:${fc.hex};${ring}" title="${fc.label}"></span>`;
  }
  if (state.endpointFlags.has(endpointKey)) {
    html += `<span class="flag-picker-clear" title="Remove flag">✕</span>`;
  }
  $globalPicker.innerHTML = html;
  $globalPicker.classList.add("open");
  _pickerKey = endpointKey;

  // Color dot clicks
  $globalPicker.querySelectorAll(".flag-picker-dot").forEach(dot => {
    dot.addEventListener("click", (e) => {
      e.stopPropagation();
      state.endpointFlags.set(endpointKey, dot.dataset.color);
      closeFlagPicker();
      renderEndpointList();
      renderFlagFilters();
    });
  });

  // Clear click
  const clearBtn = $globalPicker.querySelector(".flag-picker-clear");
  if (clearBtn) {
    clearBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      state.endpointFlags.delete(endpointKey);
      closeFlagPicker();
      renderEndpointList();
      renderFlagFilters();
    });
  }
}

function closeFlagPicker() {
  $globalPicker.classList.remove("open");
  $globalPicker.innerHTML = "";
  _pickerKey = null;
}

// Close picker on outside click
document.addEventListener("click", (e) => {
  if (_pickerKey && !e.target.closest(".flag-picker-global") && !e.target.classList.contains("flag-dot")) {
    closeFlagPicker();
  }
});

// Render flag filter dots in the filter bar (multi-select)
function renderFlagFilters() {
  const $ff = $("flagFilters");
  const usedColors = new Set(state.endpointFlags.values());

  if (usedColors.size === 0) {
    $ff.innerHTML = "";
    if (state.activeFlagFilter.size > 0) {
      state.activeFlagFilter.clear();
      renderEndpointList();
    }
    return;
  }

  let html = `<span style="color:var(--text-muted);font-size:9px;margin-right:2px">Flags:</span>`;
  for (const fc of FLAG_COLORS) {
    if (!usedColors.has(fc.id)) continue;
    const active = state.activeFlagFilter.has(fc.id) ? " active" : "";
    html += `<span class="flag-filter-dot${active}" data-color="${fc.id}" style="background:${fc.hex}" title="${fc.label}"></span>`;
  }
  if (state.activeFlagFilter.size > 0) {
    html += `<span class="flag-filter-clear" title="Clear all filters">✕ CLEAR</span>`;
  }
  $ff.innerHTML = html;

  // Each dot toggles itself in the filter set
  $ff.querySelectorAll(".flag-filter-dot").forEach(dot => {
    dot.addEventListener("click", () => {
      const color = dot.dataset.color;
      if (state.activeFlagFilter.has(color)) {
        state.activeFlagFilter.delete(color);
      } else {
        state.activeFlagFilter.add(color);
      }
      renderEndpointList();
      renderFlagFilters();
    });
  });

  const clr = $ff.querySelector(".flag-filter-clear");
  if (clr) {
    clr.addEventListener("click", () => {
      state.activeFlagFilter.clear();
      renderEndpointList();
      renderFlagFilters();
    });
  }
}

// ═══════════════════════════════════════════════════════════════════
// Export Warning
// ═══════════════════════════════════════════════════════════════════

function showExportWarning() {
  const el = $("exportWarningToast");
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 8000);
}

// ═══════════════════════════════════════════════════════════════════
// Utilities
// ═══════════════════════════════════════════════════════════════════

function escHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function escAttr(str) {
  return str.replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function methodOrder(m) {
  return { get: 0, post: 1, put: 2, patch: 3, delete: 4, options: 5, head: 6 }[m] ?? 99;
}

/** Copy button for a Body | Schema tab bar; copies the view that is shown. */
function copyButtonHtml(status) {
  return `<button class="resp-copy" data-status="${escAttr(String(status))}" title="Copy the shown body or schema">⧉ Copy</button>`;
}

/**
 * Copy text to the clipboard. DevTools panels may refuse the async Clipboard
 * API (no focus or permission), so fall back to a selected textarea.
 * @returns {Promise<boolean>}
 */
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch { /* fall back below */ }

  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand("copy");
  ta.remove();
  return ok;
}

$detail.addEventListener("click", async (e) => {
  const btn = e.target.closest(".resp-copy");
  if (!btn) return;

  const status = btn.dataset.status;
  const view = $detail.querySelector(`.resp-tab.active[data-status="${status}"]`)?.dataset.view || "body";
  const el = $detail.querySelector(view === "schema" ? `#respSchema_${status}` : `#respBody_${status}`);
  if (!el || el.dataset.empty) {
    showToast("Nothing to copy");
    return;
  }

  // Copy only displayed JSON text: never raw data attributes or eye buttons.
  if (await copyText(visibleTextNodes(el).map(node => node.data).join(""))) {
    btn.textContent = "✓ Copied";
    setTimeout(() => { btn.textContent = "⧉ Copy"; }, 1200);
  } else {
    showToast("Copy failed");
  }
});

function showToast(message) {
  const t = $("toast");
  t.textContent = message;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 2500);
}

function formatTime(ts) {
  const d = new Date(ts);
  const h = String(d.getHours()).padStart(2, "0");
  const m = String(d.getMinutes()).padStart(2, "0");
  const s = String(d.getSeconds()).padStart(2, "0");
  return `${h}:${m}:${s}`;
}

function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

/** Inferred code values must not expose a field the user marked sensitive. */
function schemaHtml(schema, endpointKey, where) {
  const annotated = annotateSchema(schema, state.sensitiveRules, fieldRulesFor(state.sensitiveRules, where, endpointKey));
  return syntaxHighlight(annotated, (_, value) => {
    if (value && typeof value === "object" && value["x-sensitive"] && value.enum) {
      const { enum: omitted, ...structure } = value;
      return structure;
    }
    return value;
  });
}

function syntaxHighlight(obj, replacer = null) {
  return JSON.stringify(obj, replacer, 2)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"([^"]+)":/g, '<span style="color:var(--info)">"$1"</span>:')
    .replace(/: "([^"]+)"/g, ': <span style="color:var(--success)">"$1"</span>')
    .replace(/: (\d+)/g, ': <span style="color:var(--warning)">$1</span>')
    .replace(/: (true|false)/g, ': <span style="color:var(--danger)">$1</span>');
}

// ═══════════════════════════════════════════════════════════════════
// Captured headers
// ═══════════════════════════════════════════════════════════════════

function renderHeaders(snap) {
  if (!snap) return "";
  const groups = [
    ["Request Headers", snap.headers || []],
    ["Response Headers", snap.responseHeaders || []]
  ];
  return `<details class="detail-section" data-detail-tabs="headers">
    <summary class="detail-section-title">Headers (latest request)</summary>
    ${searchBarHtml("headersSearch", "Search in headers...", true)}
    <div id="headersContent">${groups.map(([label, headers]) => `
      <div class="detail-section-title">${label} (${headers.length})</div>
      <table class="param-table">${headers.map(h =>
        `<tr><td>${escHtml(h.name)}</td><td>${headerValueHtml(h)}</td></tr>`).join("")}</table>`).join("")}</div>
  </details>`;
}

function headerValueHtml(header) {
  return SENSITIVE_HEADER_NAMES.has(header.name.toLowerCase())
    ? `<span class="header-masked" title="${REVEAL_HINT}">${escHtml(maskValue(header.value))}</span>
       <span class="header-real" hidden>${escHtml(header.value)}</span>
       <button class="header-reveal" data-reveal-header aria-pressed="false" title="Reveal value">👁</button>`
    : escHtml(header.value);
}

// ─── Sensitive field marking ─────────────────────────────────────

const ESC_CHARS = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escText = (s) => String(s).replace(/[&<>"']/g, c => ESC_CHARS[c]);

const HIDDEN_VALUE = "••••••••";

const REVEAL_HINT = "Click to show the value";

function revealButtonHtml() {
  return `<button class="header-reveal value-reveal" data-reveal-value aria-pressed="false" aria-label="Show sensitive value" title="Show sensitive value">👁</button>`;
}

/** Conceal a textual occurrence outside a markable JSON tree (URL or search result). */
function concealedTextHtml(text) {
  return `<span class="concealed-text" data-value="${escText(text)}" data-mask="${HIDDEN_VALUE}" data-concealed="true" title="${REVEAL_HINT}">${HIDDEN_VALUE}</span>${revealButtonHtml()}`;
}

function hasValueRules() {
  for (const _ in state.sensitiveRules.values) return true;
  return false;
}

/**
 * A URL string with the parts hidden that were marked as exact values, for display;
 * null when it has none. `label` names the categories involved.
 */
function partMaskedUrl(value) {
  if (typeof value !== "string" || !hasValueRules()) return null;
  const tokens = urlTokens(value);
  if (!tokens) return null;
  const labels = new Set();
  let first = null;
  const masked = tokens.map(({ raw, part }) => {
    const id = part && state.sensitiveRules.values[part.text];
    if (!id || id === "keep") return raw;
    first ??= id;
    labels.add(categoryById(state.sensitiveRules, id).label);
    return HIDDEN_VALUE;
  }).join("");
  return first ? { masked, id: first, label: [...labels].join(", ") } : null;
}

/** A marked query value or URL part must not remain visible in another rendering of its full URL. */
function urlHtml(url, endpointKey, shown = url) {
  const fieldRules = fieldRulesFor(state.sensitiveRules, "query", endpointKey);
  let sensitive = partMaskedUrl(url) !== null;
  forEachValue(urlParams(url), (value, path, key) => {
    const rule = ruleFor(state.sensitiveRules, fieldRules, path, key, value);
    if (rule && rule.id !== "keep") sensitive = true;
  });
  return sensitive ? concealedTextHtml(shown) : escText(shown);
}

function setValueConcealed(span, concealed) {
  span.dataset.concealed = String(concealed);
  if (span.classList.contains("jv-url")) {
    for (const part of span.querySelectorAll(".jvp[data-real]")) part.textContent = concealed ? part.dataset.mask : part.dataset.real;
  } else {
    span.textContent = concealed ? span.dataset.mask : span.dataset.value;
  }
  if (concealed) span.title = REVEAL_HINT;
  else span.removeAttribute("title");
  const button = span.nextElementSibling;
  button.textContent = concealed ? "👁" : "🙈";
  const label = concealed ? "Show sensitive value" : "Hide sensitive value";
  button.title = label;
  button.setAttribute("aria-label", label);
  button.setAttribute("aria-pressed", String(!concealed));
}

/** Revealing is temporary: rebuilding the view or changing its tab hides it again. */
function concealValues(root) {
  root.querySelectorAll('[data-concealed="false"]').forEach(span => {
    setValueConcealed(span, true);
    refreshValueSearch(span);
  });
}

/** Refresh an active local search after showing or hiding a value. */
function refreshValueSearch(element) {
  for (let root = element.parentElement; root; root = root.parentElement) {
    if (root._searchQuery !== undefined) {
      searchHighlight(root, root._searchCountEl, root._searchQuery);
      break;
    }
  }
}


/**
 * An absolute URL (or a path with a query) as a markable value whose parts are clickable, with each
 * query or fragment parameter on its own line. The text is still the JSON string, so copying is unchanged.
 * Parts marked as exact values are hidden behind one eye for the whole URL.
 */
function structuredUrlHtml(value, path, key, rule) {
  const tokens = urlTokens(value);
  if (!tokens || !(isAbsoluteUrl(tokens) || (value.startsWith("/") && value.includes("?")))) return null;
  const rules = state.sensitiveRules;
  const text = (raw) => escText(JSON.stringify(raw).slice(1, -1));
  let html = `"`;
  let inLine = false;
  let index = 0;
  let hidden = 0;
  let first = null;
  const labels = new Set();
  for (const { raw, part } of tokens) {
    if (!part) {
      if (raw === "?" || raw === "&" || raw === "#") {
        if (inLine) html += `</span>`;
        html += `<br><span class="url-line">`; // a break, not a block: the comma and badge stay on the last line
        inLine = true;
      }
      html += text(raw);
      continue;
    }
    const id = rules.values[part.text];
    const concealed = id && id !== "keep";
    if (concealed) {
      hidden++;
      first ??= id;
      labels.add(categoryById(rules, id).label);
    }
    html += `<span class="jvp${id ? " jvp-marked" : ""}" data-part="${index++}"${id ? ` style="--cat:${categoryColor(id)}"` : ""}${concealed
      ? ` data-real="${text(raw)}" data-mask="${HIDDEN_VALUE}" title="${escText(categoryById(rules, id).label)}"` : ""}>${concealed ? HIDDEN_VALUE : text(raw)}</span>`;
  }
  html += `"`;
  if (inLine) html += `</span>`;

  const mark = rule
    ? ` data-cat="${escText(rule.id)}" data-category-label="${escText(categoryById(rules, rule.id).label)}" data-scope="${rule.scope}" style="--cat:${categoryColor(rule.id)}"`
    : hidden ? ` data-cat="${escText(first)}" data-category-label="${escText([...labels].join(", "))}" data-scope="part" style="--cat:${categoryColor(first)}"` : "";
  return `<span class="jv jv-string jv-url" data-path="${escText(path)}" data-key="${escText(key)}" data-value="${escText(JSON.stringify(value))}"${mark}${hidden ? ` data-concealed="true"` : ""}>${html}</span>${hidden ? revealButtonHtml() : ""}`;
}

/**
 * JSON as HTML laid out like JSON.stringify(value, null, 2), with every
 * primitive in a clickable span carrying its field path and key.
 */
function jsonTreeHtml(value, path, key, indent, fieldRules) {
  if (value === null || typeof value !== "object") {
    const rule = ruleFor(state.sensitiveRules, fieldRules, path, key, value);
    if (typeof value === "string" && (!rule || rule.id === "keep")) {
      const structured = structuredUrlHtml(value, path, key, rule);
      if (structured) return structured;
    }
    const partial = rule ? null : partMaskedUrl(value); // a URL with marked parts
    const type = value === null ? "null" : typeof value;
    const mark = rule
      ? ` data-cat="${escText(rule.id)}" data-category-label="${escText(categoryById(state.sensitiveRules, rule.id).label)}" data-scope="${rule.scope}" style="--cat:${categoryColor(rule.id)}"`
      : partial
        ? ` data-cat="${escText(partial.id)}" data-category-label="${escText(partial.label)}" data-scope="part" style="--cat:${categoryColor(partial.id)}"`
        : "";
    const concealed = partial || (rule && rule.id !== "keep");
    const text = JSON.stringify(value);
    const mask = JSON.stringify(partial ? partial.masked : HIDDEN_VALUE);
    const privateAttrs = concealed
      ? ` data-value="${escText(text)}" data-mask="${escText(mask)}" data-concealed="true" title="${REVEAL_HINT}"` : "";
    return `<span class="jv jv-${type}" data-path="${escText(path)}" data-key="${escText(key)}"${mark}${privateAttrs}>${escText(concealed ? mask : text)}</span>${concealed ? revealButtonHtml() : ""}`;
  }

  const pad = "  ".repeat(indent + 1);
  const end = "  ".repeat(indent);

  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    const items = value.map(item => pad + jsonTreeHtml(item, itemPath(path), key, indent + 1, fieldRules));
    return `[\n${items.join(",\n")}\n${end}]`;
  }

  const entries = Object.entries(value);
  if (entries.length === 0) return "{}";
  const lines = entries.map(([k, v]) => {
    const childKey = childPath("", k) === "*" ? "" : k;
    return `${pad}<span class="jk">${escText(JSON.stringify(k))}</span>: ` +
      jsonTreeHtml(v, childPath(path, k), childKey, indent + 1, fieldRules);
  });
  return `{\n${lines.join(",\n")}\n${end}}`;
}

/** Marks of this endpoint (request and response) and all key marks, with export/import. */
function renderSensitiveRulesList(endpointKey) {
  const rules = state.sensitiveRules;
  const label = (id) => catChipHtml(id);
  let rows = "";

  for (const where of BODY_KINDS) {
    for (const [path, id] of Object.entries(fieldRulesFor(rules, where, endpointKey) || {})) {
      rows += `<tr><td>${where}: ${escText(path || "(root)")}</td><td>${label(id)} — this endpoint
        <button class="header-reveal" data-remove-field="${escText(path)}" data-where="${where}" title="Remove mark">✕</button></td></tr>`;
    }
  }
  for (const [key, id] of Object.entries(rules.keys)) {
    rows += `<tr><td>every "${escText(key)}"</td><td>${label(id)} — all endpoints
      <button class="header-reveal" data-remove-key="${escText(key)}" title="Remove mark">✕</button></td></tr>`;
  }
  for (const [text, id] of Object.entries(rules.values)) {
    rows += `<tr><td>exact value ${concealedTextHtml(text)}</td><td>${label(id)} — everywhere
      <button class="header-reveal" data-remove-value="${escText(text)}" title="Remove mark">✕</button></td></tr>`;
  }

  return `<div class="detail-section" data-detail-tabs="payload response schema" data-marks>
    <div class="detail-section-title">Sensitive fields
      <span class="sens-actions">
        <button class="btn btn-sm" data-sens-action="export" title="Download all marks as JSON">↓ Export marks</button>
        <button class="btn btn-sm" data-sens-action="import" title="Add marks from a JSON file">↑ Import marks</button>
      </span>
    </div>
    ${rows
      ? `<table class="param-table">${rows}</table>`
      : `<span style="color:var(--text-muted)">No marks for this endpoint yet.</span>`}
  </div>`;
}

function exportSensitiveRules() {
  if (!hasExportableRules(state.sensitiveRules)) {
    showToast(hasValueRules() ? "Only exact-value marks exist; they hold real values and are not exported" : "No marks to export yet");
    return;
  }
  downloadJson({ generator: "Jnator sensitive fields", ...exportableRules(state.sensitiveRules) }, `jnator-sensitive-fields-${today()}.json`);
  showToast(hasValueRules() ? "Exported marks; exact-value marks stay out of the file (they hold real values)" : "Exported marks");
}

const $sensImportFile = $("sensImportFile");

$sensImportFile.addEventListener("change", async () => {
  const file = $sensImportFile.files[0];
  $sensImportFile.value = "";
  if (!file) return;

  let data;
  try { data = JSON.parse(await file.text()); } catch {
    showToast("Not a JSON file");
    return;
  }
  importMarks(data);
});

/** Add the marks and categories of a parsed marks file; a mark replaces the same mark that exists. */
function importMarks(data) {
  const before = state.sensitiveRules.categories.length;
  const count = mergeRules(state.sensitiveRules, data);
  const added = state.sensitiveRules.categories.length - before;
  if (count === 0 && added === 0) {
    showToast("No new marks or categories found in this file");
    return;
  }
  sensitiveRulesChanged();
  showToast(`Imported ${count} mark${count === 1 ? "" : "s"}${added ? ` and ${added} categor${added === 1 ? "y" : "ies"}` : ""}`);
}

/** Refresh the detail panel after changing marks. */
function rerenderMarkedTab() {
  if (state.selectedKey && state.endpoints.has(state.selectedKey)) renderDetail(state.selectedKey);
  else if (!state.selectedKey) renderGlobalOverview();
}

/**
 * Attributes that make a container a markable tree: values inside are
 * clickable, and the picker knows the endpoint and body kind.
 * `params` marks query strings and form bodies, whose values are text.
 */
function treeAttrs(where, endpointKey, params = false) {
  return `data-where="${where}" data-endpoint="${escText(endpointKey)}"${params ? ' data-params="1"' : ""}`;
}

/** Fill an existing element with a markable tree. */
function fillTree(el, value, where, endpointKey, params = false) {
  el.classList.add("json-tree");
  el.dataset.where = where;
  el.dataset.endpoint = endpointKey;
  if (params) el.dataset.params = "1";
  el.innerHTML = jsonTreeHtml(value, "", "", 0, fieldRulesFor(state.sensitiveRules, where, endpointKey));
}

function sensitiveRulesChanged() {
  closeSensitivePicker();
  rerenderMarkedTab();
}

// ─── Category choice: one look everywhere ────────────────────────
// A category is shown as a coloured chip, chosen with one button that opens one menu: the same
// list as the value picker, with the same colours, and an "Add category…" at the end.

/** A category as a coloured chip, in its own colour. */
function catChipHtml(id) {
  const category = categoryById(state.sensitiveRules, id);
  return `<span class="cat-chip" style="--cat:${categoryColor(id)}">${escText(category ? category.label : id)}</span>`;
}

function catSelectInner(id, placeholder) {
  return `${id ? catChipHtml(id) : `<span class="cat-placeholder">${escText(placeholder)}</span>`}<span class="cat-caret" aria-hidden="true">▾</span>`;
}

/** The button that opens the category menu; `kind` says what a choice does (see `openSelectMenu`). */
function catSelectHtml(kind, current, placeholder, attributes = "") {
  return `<button type="button" class="cat-select" data-cat-select="${kind}" data-current="${escAttr(current || "")}"
    data-placeholder="${escAttr(placeholder)}" aria-haspopup="listbox" aria-expanded="false" ${attributes}>${catSelectInner(current, placeholder)}</button>`;
}

function setCatSelect(button, id) {
  button.dataset.current = id;
  button.innerHTML = catSelectInner(id, button.dataset.placeholder);
}

/** All categories as the list of the value picker and the menu: a colour dot, the label, optionally a marker preview. */
function categoryListHtml(current, markerOf) {
  return `<div class="sens-picker-list">${categoriesFor(state.sensitiveRules).map(c =>
    `<button type="button" class="sens-cat${current === c.id ? " active" : ""}" data-cat="${c.id}" style="--cat:${categoryColor(c.id)}">
      <span class="cat-name"><span class="cat-dot"></span>${escText(c.label)}</span>${markerOf ? `<code>${escText(String(markerOf(c.id)))}</code>` : ""}</button>`).join("")}</div>`;
}

const $catMenu = $("categoryMenu");
/** @type {{ anchor: HTMLElement, onChoose: (id: string) => void }|null} */
let _catMenu = null;

function closeCategoryMenu() {
  if (_catMenu) _catMenu.anchor.setAttribute("aria-expanded", "false");
  _catMenu = null;
  $catMenu.classList.remove("open");
  $catMenu.innerHTML = "";
}

function openCategoryMenu(anchor, { current, onChoose }) {
  closeSensitivePicker();
  closeCategoryMenu();
  _catMenu = { anchor, onChoose };
  anchor.setAttribute("aria-expanded", "true");
  $catMenu.innerHTML = `${categoryListHtml(current)}<button type="button" class="sens-cat" data-add-category><span class="cat-name">＋ Add category…</span></button>${categoryFormHtml("menu")}`;
  $catMenu.classList.add("open");
  placeCategoryMenu();
  ($catMenu.querySelector(".sens-cat.active") || $catMenu.querySelector(".sens-cat")).focus();
}

/** Below the button, or above it when there is no room, always inside the window; again when the form opens. */
function placeCategoryMenu() {
  const rect = _catMenu.anchor.getBoundingClientRect();
  const { offsetWidth: w, offsetHeight: h } = $catMenu;
  $catMenu.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - w - 8))}px`;
  $catMenu.style.top = `${Math.max(8, Math.min(rect.bottom + 4, window.innerHeight - h - 8))}px`;
}

$catMenu.addEventListener("click", (e) => {
  if (!_catMenu) return;
  if (e.target.closest("[data-add-category]")) {
    const form = $catMenu.querySelector("[data-category-form]");
    form.hidden = false;
    placeCategoryMenu();
    form.elements.categoryName.focus();
    form.elements.categoryName.scrollIntoView({ block: "nearest" });
    return;
  }
  const option = e.target.closest("[data-cat]");
  if (!option) return;
  const { onChoose } = _catMenu;
  closeCategoryMenu();
  onChoose(option.dataset.cat);
});

$catMenu.addEventListener("submit", (e) => {
  const form = e.target.closest("[data-category-form]");
  if (!form || !_catMenu) return;
  e.preventDefault();
  const category = categoryFromForm(form);
  if (!category) return;
  const { onChoose } = _catMenu;
  closeCategoryMenu();
  onChoose(category.id);
});

/** What a choice does depends on where the button is. */
function openSelectMenu(button) {
  if (_catMenu?.anchor === button) { closeCategoryMenu(); return; } // a second click closes it
  const index = Number(button.dataset.index);
  const actions = {
    row(id) {
      const value = valuesView.visible[index];
      setValueRule(state.sensitiveRules, value.text, id);
      keepScroll(sensitiveRulesChanged);
      showToast(`Marked this value everywhere as ${categoryById(state.sensitiveRules, id).label}`);
    },
    group(id) {
      const group = valuesView.groups[index];
      setKeyRule(state.sensitiveRules, group.key, id);
      keepScroll(sensitiveRulesChanged);
      showToast(`Marked every “${group.key}” field on all endpoints as ${categoryById(state.sensitiveRules, id).label}`);
    },
    datekey(id) {
      const field = datesView.fields[index];
      setKeyRule(state.sensitiveRules, field.key, id);
      keepScroll(sensitiveRulesChanged, "datesList");
      showToast(`Marked every “${field.key}” field on all endpoints as ${categoryById(state.sensitiveRules, id).label}`);
    },
    bulk(id) { valuesView.category = id; setCatSelect(button, id); updateValuesSelection(); },
    global(id) { globalPicks.category.set(button.dataset.name, id); setCatSelect(button, id); },
    mark(id) { setCatSelect(button, id); }
  };
  openCategoryMenu(button, { current: button.dataset.current || undefined, onChoose: actions[button.dataset.catSelect] });
}

function categoryFormHtml(mode) {
  return `<form class="custom-category-form" data-category-form="${mode}" hidden>
    <label>Category name
      <input type="text" name="categoryName" maxlength="80" required placeholder="e.g. Financial data">
    </label>
    <button class="btn btn-sm" type="submit">${mode === "picker" ? "Add &amp; mark" : "Add category"}</button>
    <span class="category-error" role="status"></span>
  </form>`;
}

function categoryFromForm(form) {
  try {
    const category = addCategory(state.sensitiveRules, form.elements.categoryName.value);
    form.querySelector(".category-error").textContent = "";
    return category;
  } catch (error) {
    form.querySelector(".category-error").textContent = error.message;
    return null;
  }
}

const $sensPicker = $("sensitivePicker");
/** @type {{ path: string, key: string, where: import("./lib/sensitive-categories.js").BodyKind, endpointKey: string, value: *, isParams: boolean, parts: Array<{ kind: string, text: string }> }|null} */
let _sensTarget = null;

/** How often each text occurs in the captured bodies and queries, whole or as a part of a URL. */
function countOccurrences(texts) {
  const counts = new Map(texts.map(text => [text, 0]));
  const wanted = [...counts.keys()];
  for (const endpoint of state.endpoints.values()) {
    for (const snapshot of endpoint.snapshots) {
      for (const { body } of markableBodies(snapshot)) {
        forEachValue(body, value => {
          const whole = valueKey(value);
          if (whole !== null && counts.has(whole)) counts.set(whole, counts.get(whole) + 1);
          if (typeof value !== "string" || !wanted.some(text => value.includes(text))) return;
          for (const part of urlParts(value)) {
            if (counts.has(part.text) && part.text !== whole) counts.set(part.text, counts.get(part.text) + 1);
          }
        });
      }
    }
  }
  return counts;
}

const partBullets = (text) => "•".repeat(Math.min(8, [...text].length));

function partsHtml(parts, counts) {
  return `<div class="sens-parts">
    <div class="sens-picker-auto">This value is a URL. Mark a part of it; the mark applies wherever that exact text appears, as a URL part or a whole value.</div>
    <button class="sens-cat" type="button" data-parts-toggle aria-pressed="false">👁 Show parts</button>
    <label class="sens-part"><input type="radio" name="sensPart" value="-1" checked> Whole value</label>
    ${parts.map((part, i) => {
      const id = state.sensitiveRules.values[part.text];
      return `<label class="sens-part"><input type="radio" name="sensPart" value="${i}">
        ${escText(PART_LABELS[part.kind])}
        <span class="sens-part-text" data-text="${escText(part.text)}">${partBullets(part.text)}</span>
        <span class="overview-source">×${counts.get(part.text)}</span>${id ? ` ${catChipHtml(id)}` : ""}</label>`;
    }).join("")}
  </div>`;
}

/** Index of the URL part chosen in the picker, or -1 for the whole value. */
function selectedPartIndex() {
  const chosen = $sensPicker.querySelector('input[name="sensPart"]:checked');
  return chosen ? Number(chosen.value) : -1;
}

/** Category buttons and the remove button, for the whole value or the chosen URL part. */
function pickerChoicesHtml() {
  const { path, key, where, endpointKey, value, isParams, parts } = _sensTarget;
  const rules = state.sensitiveRules;
  const part = parts[selectedPartIndex()];
  const markerValue = part ? part.text : isParams && typeof value === "string" ? typedParamValue(value) : value;
  const rule = part ? null : ruleFor(rules, fieldRulesFor(rules, where, endpointKey), path, key, value);
  const current = part ? rules.values[part.text] : rule?.id;
  const autoMarked = rule?.scope === "automatic";

  let html = categoryListHtml(current, id => (id === "keep" ? "real value" : typeMarker(markerValue, id)));
  html += `<button type="button" class="sens-cat" data-add-category><span class="cat-name">＋ Add category…</span></button>${categoryFormHtml("picker")}`;
  if (current) html += `<button class="sens-cat sens-remove" data-remove>${autoMarked ? "Not sensitive: stop masking automatically" : "Remove mark"}</button>`;
  return html;
}

/** @param {Element|null} [partEl] - The URL part that was clicked, if the value is a URL */
function openSensitivePicker(span, partEl = null) {
  const tree = span.closest("[data-where]");
  let value;
  try { value = JSON.parse(span.dataset.value ?? span.textContent); } catch { return; }
  openFieldPicker({
    endpointKey: tree.dataset.endpoint, path: span.dataset.path,
    key: span.dataset.key, where: tree.dataset.where, params: tree.dataset.params === "1"
  }, value, (partEl || span).getBoundingClientRect(), partEl ? Number(partEl.dataset.part) : -1);
}

/** Scope options and category buttons follow whether a URL part or the whole value is chosen. */
function syncPickerPart() {
  const part = selectedPartIndex() >= 0;
  $("sensScopeKey").disabled = part || !_sensTarget.key;
  $("sensScopeValue").disabled = part || valueKey(_sensTarget.value) === null;
  $sensPicker.querySelector(".sens-picker-dyn").innerHTML = pickerChoicesHtml();
}

function openFieldPicker({ endpointKey, path, key, where, params: isParams }, value, rect, partIndex = -1) {
  if (!state.endpoints.has(endpointKey)) return;
  const rule = ruleFor(state.sensitiveRules, fieldRulesFor(state.sensitiveRules, where, endpointKey), path, key, value);
  const anonymizer = createAnonymizer();
  const automatic = isParams && typeof value === "string"
    ? anonymizer.anonymizeParamText(value, key)
    : anonymizer.anonymizeValue(value, key);
  const exact = valueKey(value);
  const allParts = typeof value === "string" ? urlParts(value) : [];
  const parts = allParts.filter(part => valueKey(part.text) !== null);
  const counts = countOccurrences([...new Set([...(exact === null ? [] : [exact]), ...parts.map(part => part.text)])]);
  _sensTarget = { path, key, where, endpointKey, value, isParams: !!isParams, parts };

  $sensPicker.innerHTML = ""; // a previous picker's radio buttons must not decide the first render
  $sensPicker.innerHTML = `<div class="sens-picker-title">${where}: ${escText(path || "(root)")}</div>
    <div class="sens-picker-auto">Without a mark: <code>${escText(JSON.stringify(automatic))}</code></div>
    <label class="sens-picker-scope"><input type="checkbox" id="sensScopeKey"
      ${rule?.scope === "key" || rule?.scope === "automatic" ? "checked" : ""} ${key ? "" : "disabled"}>
      Every "${escText(key || "—")}" field on all endpoints</label>
    <label class="sens-picker-scope"><input type="checkbox" id="sensScopeValue"
      ${rule?.scope === "value" ? "checked" : ""} ${exact === null ? "disabled" : ""}>
      This exact value everywhere <span class="overview-source">(${exact === null ? 0 : counts.get(exact)} in captured data)</span></label>
    ${parts.length ? partsHtml(parts, counts) : ""}
    <div class="sens-picker-dyn">${pickerChoicesHtml()}</div>`;
  $sensPicker.classList.add("open");
  const chosen = parts.indexOf(allParts[partIndex]);
  if (chosen >= 0) {
    $sensPicker.querySelector(`input[name="sensPart"][value="${chosen}"]`).checked = true;
    syncPickerPart();
  }

  // Below the value, kept inside the window
  const { offsetWidth: w, offsetHeight: h } = $sensPicker;
  const left = Math.max(8, Math.min(rect.left, window.innerWidth - w - 8));
  const top = rect.bottom + 4 + h > window.innerHeight ? Math.max(8, rect.top - h - 4) : rect.bottom + 4;
  $sensPicker.style.left = `${left}px`;
  $sensPicker.style.top = `${top}px`;
}

$sensPicker.addEventListener("change", (e) => {
  if (!_sensTarget) return;
  const scopeKey = $("sensScopeKey");
  const scopeValue = $("sensScopeValue");
  if (e.target === scopeKey && scopeKey.checked) scopeValue.checked = false;
  if (e.target === scopeValue && scopeValue.checked) scopeKey.checked = false;
  if (e.target.name === "sensPart") syncPickerPart(); // a URL part is always marked as an exact text
});

function closeSensitivePicker() {
  $sensPicker.classList.remove("open");
  $sensPicker.innerHTML = "";
  _sensTarget = null;
}

function applySensitiveCategory(id) {
  const { path, key, where, endpointKey, value, parts } = _sensTarget;
  const rules = state.sensitiveRules;
  const part = parts[selectedPartIndex()];
  if (part) {
    setValueRule(rules, part.text, id);
  } else if ($("sensScopeValue").checked) {
    setValueRule(rules, value, id);
    deleteFieldRule(rules, where, endpointKey, path); // a field rule would hide the value rule here
  } else if ($("sensScopeKey").checked && key) {
    setKeyRule(rules, key, id);
    deleteFieldRule(rules, where, endpointKey, path); // a field rule would hide the key rule here
  } else {
    setFieldRule(rules, where, endpointKey, path, id);
  }
  sensitiveRulesChanged();
}

$sensPicker.addEventListener("submit", (e) => {
  const form = e.target.closest("[data-category-form]");
  if (!form || !_sensTarget) return;
  e.preventDefault();
  const category = categoryFromForm(form);
  if (category) applySensitiveCategory(category.id);
});

$sensPicker.addEventListener("click", (e) => {
  if (!_sensTarget) return;
  const { path, key, where, endpointKey, value, parts } = _sensTarget;
  const rules = state.sensitiveRules;

  const toggle = e.target.closest("[data-parts-toggle]");
  if (toggle) {
    const show = toggle.getAttribute("aria-pressed") !== "true";
    toggle.setAttribute("aria-pressed", String(show));
    toggle.textContent = show ? "🙈 Hide parts" : "👁 Show parts";
    for (const span of $sensPicker.querySelectorAll(".sens-part-text")) {
      span.textContent = show ? span.dataset.text : partBullets(span.dataset.text);
    }
    return;
  }
  if (e.target.closest("[data-add-category]")) {
    const form = $sensPicker.querySelector("[data-category-form]");
    form.hidden = false;
    const rect = $sensPicker.getBoundingClientRect();
    $sensPicker.style.top = `${Math.max(8, Math.min(rect.top, window.innerHeight - rect.height - 8))}px`;
    form.elements.categoryName.focus();
    form.elements.categoryName.scrollIntoView({ block: "nearest" });
    return;
  }
  const catBtn = e.target.closest("[data-cat]");
  if (catBtn) {
    applySensitiveCategory(catBtn.dataset.cat);
    return;
  }

  if (e.target.closest("[data-remove]")) {
    const part = parts[selectedPartIndex()];
    const rule = part ? null : ruleFor(rules, fieldRulesFor(rules, where, endpointKey), path, key, value);
    if (part) deleteValueRule(rules, part.text);
    else if (rule?.scope === "field") deleteFieldRule(rules, where, endpointKey, path);
    else if (rule?.scope === "key") deleteKeyRule(rules, key);
    else if (rule?.scope === "automatic") setKeyRule(rules, key, "keep"); // only a decision of its own stops it
    else if (rule?.scope === "value") deleteValueRule(rules, valueKey(value));
    sensitiveRulesChanged();
  }
});

$detail.addEventListener("click", (e) => {
  const overviewReveal = e.target.closest("[data-overview-reveal]");
  if (overviewReveal) {
    const index = Number(overviewReveal.dataset.overviewReveal);
    if (overviewValueStates.has(index)) hideOverviewValue(index);
    else showOverviewValue(index, 0);
    return;
  }
  const overviewPage = e.target.closest("[data-overview-page]");
  if (overviewPage) {
    const index = Number(overviewPage.dataset.overviewIndex);
    showOverviewValue(index, overviewValueStates.get(index).position + Number(overviewPage.dataset.overviewPage));
    return;
  }
  // The masked header text itself shows the value, like the eye button does
  const reveal = e.target.closest("[data-reveal-header]") || e.target.closest(".header-masked")?.closest("td")?.querySelector("[data-reveal-header]");
  if (reveal) {
    const cell = reveal.closest("td");
    const real = cell.querySelector(".header-real");
    real.hidden = !real.hidden;
    cell.querySelector(".header-masked").hidden = !real.hidden;
    reveal.textContent = real.hidden ? "👁" : "🙈";
    reveal.title = real.hidden ? "Reveal value" : "Hide value";
    reveal.setAttribute("aria-pressed", String(!real.hidden));
    refreshValueSearch(real);
    return;
  }
  const action = e.target.closest("[data-sens-action]");
  if (action) {
    if (action.dataset.sensAction === "export") exportSensitiveRules();
    else $sensImportFile.click();
    return;
  }
  const removeField = e.target.closest("[data-remove-field]");
  if (removeField) {
    deleteFieldRule(state.sensitiveRules, removeField.dataset.where, removeField.dataset.endpoint ?? state.selectedKey, removeField.dataset.removeField);
    sensitiveRulesChanged();
    return;
  }
  const removeKey = e.target.closest("[data-remove-key]");
  if (removeKey) {
    deleteKeyRule(state.sensitiveRules, removeKey.dataset.removeKey);
    sensitiveRulesChanged();
    return;
  }
  const removeValue = e.target.closest("[data-remove-value]");
  if (removeValue) {
    deleteValueRule(state.sensitiveRules, removeValue.dataset.removeValue);
    sensitiveRulesChanged();
  }
});

// Value clicks in any markable tree open the picker;
// other clicks outside the picker close it.
document.addEventListener("click", (e) => {
  const reveal = e.target.closest("[data-reveal-value]");
  if (reveal) {
    const span = reveal.previousElementSibling;
    setValueConcealed(span, span.dataset.concealed !== "true");
    closeSensitivePicker();
    refreshValueSearch(span);
    return;
  }
  const overviewButton = e.target.closest("[data-overview-field]");
  if (overviewButton) {
    const field = overviewFields[Number(overviewButton.dataset.overviewField)];
    if (field.editable) openFieldPicker(field, field.sample, overviewButton.getBoundingClientRect());
    else {
      closeSensitivePicker();
      selectDetailTab(field.where === "response" ? "response" : "payload");
    }
    return;
  }
  const catSelect = e.target.closest(".cat-select");
  if (catSelect) {
    openSelectMenu(catSelect);
    return;
  }
  if (_catMenu && !e.target.closest("#categoryMenu")) closeCategoryMenu();
  // Hidden stars show the value on a click. A URL with some parts hidden reveals only from a hidden part,
  // so a visible part still opens the picker; a shown value opens the picker as before.
  const hidden = e.target.closest('[data-concealed="true"]');
  if (hidden && !e.target.closest("#sensitivePicker") && (!hidden.classList.contains("jv-url") || e.target.closest(".jvp[data-real]"))) {
    setValueConcealed(hidden, false);
    closeSensitivePicker();
    refreshValueSearch(hidden);
    return;
  }
  const valueSpan = e.target.closest(".json-tree .jv");
  if (valueSpan) {
    openSensitivePicker(valueSpan, e.target.closest(".jvp"));
    return;
  }
  if (_sensTarget && !e.target.closest("#sensitivePicker")) closeSensitivePicker();
});

function maskValue(value) {
  if (!value || value.length <= 12) return "••••••••";
  return value.slice(0, 8) + "••••" + value.slice(-4);
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && _catMenu) closeCategoryMenu();
  else if (e.key === "Escape" && _sensTarget) closeSensitivePicker();
});

// ═══════════════════════════════════════════════════════════════════
// Shared Search Engine
// ═══════════════════════════════════════════════════════════════════

/** Text that is actually displayed: hidden header values and controls are excluded. */
function visibleTextNodes(root) {
  const nodes = [];
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      return node.parentElement.closest("button, [hidden]") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT;
    }
  });
  while (walker.nextNode()) nodes.push(walker.currentNode);
  return nodes;
}

/** Highlight visible text in place, keeping value spans, reveal buttons and hidden values intact. */
function searchHighlight(bodyEl, countEl, query) {
  if (!bodyEl) return;
  bodyEl._searchQuery = query;
  bodyEl._searchCountEl = countEl;
  bodyEl.querySelectorAll("mark.search-hit").forEach(mark => mark.replaceWith(document.createTextNode(mark.textContent)));
  bodyEl.normalize();

  const nodes = visibleTextNodes(bodyEl);
  const text = nodes.map(node => node.data).join("");
  const matches = [];
  if (query) {
    const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const regex = new RegExp(escaped, "gi");
    let match;
    while ((match = regex.exec(text)) !== null) matches.push(match.index);
  }
  bodyEl._searchTotal = matches.length;
  bodyEl._searchIdx = matches.length ? Math.max(0, Math.min(bodyEl._searchIdx ?? 0, matches.length - 1)) : -1;
  if (countEl) countEl.textContent = !query ? "" : matches.length ? `${bodyEl._searchIdx + 1} of ${matches.length}` : "0 results";
  if (!matches.length) return;

  let offset = 0;
  let matchIndex = 0;
  for (const node of nodes) {
    const end = offset + node.data.length;
    while (matchIndex < matches.length && matches[matchIndex] + query.length <= offset) matchIndex++;
    if (matchIndex < matches.length && matches[matchIndex] < end) {
      const fragment = document.createDocumentFragment();
      let cursor = 0;
      for (let i = matchIndex; i < matches.length && matches[i] < end; i++) {
        const start = Math.max(0, matches[i] - offset);
        const stop = Math.min(node.data.length, matches[i] + query.length - offset);
        fragment.append(node.data.slice(cursor, start));
        const mark = document.createElement("mark");
        mark.className = i === bodyEl._searchIdx ? "search-hit current" : "search-hit";
        mark.dataset.matchIdx = String(i);
        mark.textContent = node.data.slice(start, stop);
        fragment.append(mark);
        cursor = stop;
      }
      fragment.append(node.data.slice(cursor));
      node.replaceWith(fragment);
    }
    offset = end;
  }
  bodyEl.querySelector("mark.current")?.scrollIntoView({ behavior: "smooth", block: "center" });
}

function searchNav(bodyEl, countEl, query, direction) {
  if (!bodyEl || bodyEl._searchTotal <= 0) return;
  bodyEl._searchIdx = direction === "next"
    ? (bodyEl._searchIdx + 1) % bodyEl._searchTotal
    : (bodyEl._searchIdx - 1 + bodyEl._searchTotal) % bodyEl._searchTotal;
  searchHighlight(bodyEl, countEl, query);
}

/**
 * Search inside a textarea using setSelectionRange.
 * Stores _matches and _matchIdx on the textarea element.
 */
function searchTextarea(ta, countEl, query) {
  if (!ta) return;
  const text = ta.value;

  if (!query) {
    ta._matches = [];
    ta._matchIdx = -1;
    if (countEl) countEl.textContent = "";
    return;
  }

  const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const regex = new RegExp(escaped, "gi");
  const matches = [];
  let m;
  while ((m = regex.exec(text)) !== null) matches.push({ start: m.index, end: m.index + query.length });

  ta._matches = matches;
  ta._matchIdx = matches.length > 0 ? 0 : -1;

  if (matches.length === 0) {
    if (countEl) countEl.textContent = "0 results";
    return;
  }

  if (countEl) countEl.textContent = `1 of ${matches.length}`;
  ta.focus();
  ta.setSelectionRange(matches[0].start, matches[0].end);
}

function searchTextareaNav(ta, countEl, direction) {
  if (!ta || !ta._matches || ta._matches.length === 0) return;
  ta._matchIdx = direction === "next"
    ? (ta._matchIdx + 1) % ta._matches.length
    : (ta._matchIdx - 1 + ta._matches.length) % ta._matches.length;
  const match = ta._matches[ta._matchIdx];
  ta.focus();
  ta.setSelectionRange(match.start, match.end);
  if (countEl) countEl.textContent = `${ta._matchIdx + 1} of ${ta._matches.length}`;
}

/**
 * Creates a standard search bar HTML string.
 * @param {string} id - Unique ID prefix
 * @param {string} placeholder - Input placeholder text
 * @param {boolean} [collapsed=false] - If true, start hidden with toggle button
 */
function searchBarHtml(id, placeholder, collapsed = false) {
  const display = collapsed ? "none" : "flex";
  let html = "";
  if (collapsed) {
    html += `<button class="search-toggle-btn" data-target="${id}" title="Search" style="background:none;border:1px solid var(--border);color:var(--text-muted);cursor:pointer;font-size:10px;padding:2px 8px;border-radius:3px;margin-bottom:4px;font-family:var(--mono)">🔍 Search</button>`;
  }
  html += `<div class="universal-search-bar" id="${id}" style="display:${display};gap:4px;align-items:center;margin-bottom:4px">
    <input type="text" class="universal-search-input" data-search-id="${id}" placeholder="${placeholder}" spellcheck="false"
      style="flex:1;padding:3px 8px;font-size:10px;font-family:var(--mono);background:var(--bg-secondary);border:1px solid var(--border);border-radius:3px;color:var(--text-primary);outline:none">
    <button class="search-nav-btn" data-dir="prev" data-search-id="${id}" title="Previous (Shift+Enter)">▲</button>
    <button class="search-nav-btn" data-dir="next" data-search-id="${id}" title="Next (Enter)">▼</button>
    <span class="universal-search-count" data-search-id="${id}" style="font-size:9px;color:var(--text-muted);font-family:var(--mono);min-width:50px"></span>
  </div>`;
  return html;
}

/**
 * Binds search events to a universal search bar controlling a target element.
 * @param {HTMLElement} container - Parent element containing the search bar
 * @param {string} searchId - The search bar ID
 * @param {function} getTarget - Returns the element to search in (can change dynamically)
 * @param {string} [mode="html"] - "html" for divs/pres, "textarea" for textareas
 */
function bindUniversalSearch(container, searchId, getTarget, mode = "html") {
  const bar = container.querySelector(`#${searchId}`);
  if (!bar) return;
  const input = bar.querySelector(".universal-search-input");
  const countEl = bar.querySelector(".universal-search-count");
  if (!input) return;

  // Toggle button
  const toggleBtn = container.querySelector(`.search-toggle-btn[data-target="${searchId}"]`);
  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const open = bar.style.display === "none";
      bar.style.display = open ? "flex" : "none";
      if (open) input.focus();
      else {
        input.value = "";
        input.dispatchEvent(new Event("input"));
      }
    });
  }

  input.addEventListener("input", () => {
    const query = input.value.trim();
    const target = getTarget();
    if (!target) return;
    if (mode === "textarea") {
      searchTextarea(target, countEl, query);
    } else {
      target._searchIdx = 0;
      searchHighlight(target, countEl, query);
    }
  });

  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      const query = input.value.trim();
      const target = getTarget();
      if (!query || !target) return;
      if (mode === "textarea") {
        searchTextareaNav(target, countEl, e.shiftKey ? "prev" : "next");
      } else {
        searchNav(target, countEl, query, e.shiftKey ? "prev" : "next");
      }
    }
  });

  // Nav buttons
  bar.querySelectorAll(".search-nav-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const query = input.value.trim();
      const target = getTarget();
      if (!query || !target) return;
      if (mode === "textarea") {
        searchTextareaNav(target, countEl, btn.dataset.dir);
      } else {
        searchNav(target, countEl, query, btn.dataset.dir);
      }
    });
  });
}

// ═══════════════════════════════════════════════════════════════════
// Init
// ═══════════════════════════════════════════════════════════════════

updateStats();
renderEndpointList();
renderFlagFilters();
