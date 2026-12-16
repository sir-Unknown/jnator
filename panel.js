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
import { urlParams, typedParamValue } from "./lib/form-params.js";
import { findValueMatches, MIN_VALUE_QUERY } from "./lib/value-search.js";
import {
  BODY_KINDS, CATEGORIES, CATEGORY_BY_ID, childPath, itemPath, emptyRules, mergeRules, ruleFor,
  fieldRulesFor, setFieldRule, deleteFieldRule, setKeyRule, deleteKeyRule, typeMarker
} from "./lib/sensitive-categories.js";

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

  activeFilters: new Set(["get", "post", "put", "patch", "delete", "options", "head"]),
  textFilter: "",

  /** @type {Set<string>} hidden server base URLs */
  hiddenServers: new Set(),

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

/** Headers considered sensitive — masked by default in inspector with reveal toggle */
const SENSITIVE_HEADER_NAMES = new Set([
  "authorization", "cookie", "set-cookie", "x-api-key",
  "x-auth-token", "x-csrf-token", "x-xsrf-token", "proxy-authorization"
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
  const key = `${method} ${normalized}`;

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
      path: normalized,
      method,
      baseUrl,
      pathParams,
      queryParams: [],
      requestSchema: null,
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

  // Infer request body schema
  if (req.postData?.text) {
    try {
      const schema = inferSchema(JSON.parse(req.postData.text));
      endpoint.requestSchema = endpoint.requestSchema
        ? mergeSchemas(endpoint.requestSchema, schema)
        : schema;
    } catch { /* non-JSON */ }
  }

  // Response schema + snapshot body (single async getContent call)
  const status = String(res.status);
  if (!endpoint.responses[status]) {
    endpoint.responses[status] = { schema: null, count: 0 };
  }
  endpoint.responses[status].count++;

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
  $statReq.textContent = state.requestCount;
  $statEnd.textContent = state.endpoints.size;
  $statSrv.textContent = state.servers.size;
}

// ═══════════════════════════════════════════════════════════════════
// Smart Search / Filtering
// ═══════════════════════════════════════════════════════════════════

function getFilteredEndpoints() {
  const result = [];
  const q = state.textFilter;

  for (const [key, ep] of state.endpoints) {
    // Method filter
    if (!state.activeFilters.has(ep.method)) continue;

    // Domain filter
    if (state.hiddenServers.has(ep.baseUrl)) continue;

    // Flag color filter (multi-select: show endpoints matching ANY selected color)
    if (state.activeFlagFilter.size > 0) {
      const epFlag = state.endpointFlags.get(key);
      if (!epFlag || !state.activeFlagFilter.has(epFlag)) continue;
    }

    // Smart text filter: search across normalized path, sample URLs, base URL
    if (q) {
      const haystack = [
        ep.path,
        ep.baseUrl,
        ...ep.sampleUrls
      ].join(" ").toLowerCase();

      if (!haystack.includes(q) && !state.valueMatchKeys.has(key)) continue;
    }

    result.push([key, ep]);
  }

  return result;
}

$filter.addEventListener("input", (e) => {
  state.textFilter = e.target.value.toLowerCase().trim();
  renderEndpointList();
  scheduleValueSearch();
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

function runValueSearch() {
  const q = state.textFilter;
  state.valueMatches = q.length >= MIN_VALUE_QUERY ? findValueMatches(state.endpoints, q) : [];
  const keys = new Set(state.valueMatches.map(m => m.endpointKey));
  const changed = keys.size !== state.valueMatchKeys.size || [...keys].some(k => !state.valueMatchKeys.has(k));
  state.valueMatchKeys = keys;
  if (changed) renderEndpointList();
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
    const rule = ruleFor(state.sensitiveRules, fieldRulesFor(state.sensitiveRules, m.where, m.endpointKey), m.path, m.key);
    rows += `<tr>
      <td><input type="checkbox" class="mark-row" data-idx="${i}" checked></td>
      <td><span class="method-badge ${m.method}">${m.method.toUpperCase()}</span> ${escText(m.endpointPath)}</td>
      <td>${m.where}: ${escText(m.path || "(root)")}</td>
      <td class="mark-sample">${highlight(m.sample)}${m.count > 1 ? ` <span class="mark-count">×${m.count}</span>` : ""}</td>
      <td>${rule ? escText(CATEGORY_BY_ID.get(rule.id).label) : ""}</td>
    </tr>`;
  });

  const options = CATEGORIES.map(c =>
    `<option value="${c.id}"${c.id === suggested ? " selected" : ""}>${escText(c.label)}</option>`).join("");

  $markOverlay.innerHTML = `<div class="mark-dialog" role="dialog" aria-label="Mark values">
    <div class="mark-dialog-title">Mark values containing “${escText(q)}”</div>
    <div class="mark-dialog-controls">
      <label>Kind of data
        <select id="markCategory">
          <option value="" disabled${suggested ? "" : " selected"}>Choose…</option>${options}
        </select>
      </label>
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
  const category = $("markCategory").value;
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
  showToast(`Marked ${selected.length} field${selected.length === 1 ? "" : "s"} as ${CATEGORY_BY_ID.get(category).label}`);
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

function hideServer(baseUrl) {
  state.hiddenServers.add(baseUrl);
  renderEndpointList();
  renderHiddenServersBar();
  showToast(`Hidden: ${baseUrl.replace(/^https?:\/\//, "")}`);
}

function restoreServer(baseUrl) {
  state.hiddenServers.delete(baseUrl);
  renderEndpointList();
  renderHiddenServersBar();
}

function renderHiddenServersBar() {
  if (state.hiddenServers.size === 0) {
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
  $hiddenBar.innerHTML = html;

  $hiddenBar.querySelectorAll(".hidden-server-tag").forEach(tag => {
    tag.addEventListener("click", () => restoreServer(tag.dataset.server));
  });
}

// ═══════════════════════════════════════════════════════════════════
// Endpoint List Rendering
// ═══════════════════════════════════════════════════════════════════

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

      // Normal endpoint selection
      if (state.selectedKey !== el.dataset.key) {
        state.logExpanded = false;
        state.logExpandedRows.clear();
      }
      state.selectedKey = el.dataset.key;
      renderEndpointList();
      renderDetail(el.dataset.key);
      // An open inspector follows the selection, on the same tab
      if (isInspectorOpen()) openInspector(el.dataset.key, _inspTab);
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

function renderDetail(key) {
  const ep = state.endpoints.get(key);
  if (!ep) return;

  let html = "";

  // Header with Edit & Resend + Inspect buttons
  html += `<div class="detail-header">
    <span class="method-badge ${ep.method}" style="font-size:13px">${ep.method.toUpperCase()}</span>
    <span class="detail-path">${escHtml(ep.path)}</span>
    <button class="btn btn-sm" id="btnInspect" title="Deep inspection view" style="margin-left:auto;font-size:11px">🔍 Inspect</button>
    <button class="btn btn-send btn-sm" id="btnEditResend" title="Edit and resend this request">✎ Edit &amp; Resend</button>
  </div>
  <div class="sens-hint">🏷 Click a value in the query parameters, request body or responses to mark it as sensitive and pick its kind.</div>`;

  // Server
  html += `<div class="detail-section">
    <div class="detail-section-title">Server</div>
    <code style="color:var(--info)">${escHtml(ep.baseUrl)}</code>
    <span style="color:var(--text-muted); margin-left:8px">(${ep.hitCount} requests observed)</span>
  </div>`;

  // Auth
  if (ep.authScheme) {
    html += `<div class="detail-section">
      <div class="detail-section-title">Authentication</div>
      <div class="schema-block">${escHtml(JSON.stringify(ep.authScheme, null, 2))}</div>
    </div>`;
  }

  // Path parameters
  if (ep.pathParams.length > 0) {
    html += `<div class="detail-section">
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
    html += `<div class="detail-section">
      <div class="detail-section-title">Query Parameters</div>
      <table class="param-table">
        <tr><th>Name</th><th>Type</th><th>Example</th></tr>
        ${ep.queryParams.map(p => `
          <tr>
            <td style="color:var(--info)">${escHtml(p.name)}</td>
            <td>${escHtml(p.schema?.type || "string")}</td>
            <td style="color:var(--text-secondary)">${escHtml(p.example || "")}</td>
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
    html += `<div class="detail-section">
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
      html += `<div class="schema-block" style="margin-top:0;display:none" id="respSchema_reqBody">${syntaxHighlight(ep.requestSchema)}</div>`;
    } else {
      html += `<div class="schema-block" style="margin-top:0;display:none" id="respSchema_reqBody" data-empty="1"><span style="color:var(--text-muted)">No schema inferred</span></div>`;
    }

    html += `</div>`;
  }

  // Responses — tabbed: Body (default) | Schema
  const statusCodes = Object.keys(ep.responses).sort();
  if (statusCodes.length > 0) {
    html += `<div class="detail-section">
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
        html += `<div class="schema-block" style="margin-top:0;display:none" id="respSchema_${status}">${syntaxHighlight(resp.schema)}</div>`;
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

    html += `<div class="detail-section">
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
          <td style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text-secondary)" title="${escAttr(snap.url)}">${escHtml(shortUrl)}</td>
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
    html += `<div class="detail-section">
      <div class="detail-section-title">Sample URLs</div>
      <div class="schema-block" style="font-size:10px; padding:8px 12px">`;
    for (const sUrl of ep.sampleUrls) {
      html += `<div class="sample-url-row">
        <span class="sample-url-text" style="color:var(--text-secondary)">${escHtml(sUrl)}</span>
        <button class="sample-url-replay" data-url="${escAttr(sUrl)}" title="Open in composer">▶ Replay</button>
      </div>`;
    }
    html += `</div></div>`;
  }

  $detail.innerHTML = html;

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

      if (bodyEl) bodyEl.style.display = view === "body" ? "block" : "none";
      if (schemaEl) schemaEl.style.display = view === "schema" ? "block" : "none";

      // Clear search when switching tabs (resets highlights on both panels)
      const input = $detail.querySelector(`.resp-search-input[data-status="${status}"]`);
      if (input && input.value) {
        input.value = "";
        // Restore both panels
        [bodyEl, schemaEl].forEach(el => {
          if (el && el._originalHTML !== undefined) {
            el.innerHTML = el._originalHTML;
            el._searchIdx = -1;
            el._searchTotal = 0;
          }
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
        let display = snap.responseBody;
        try { display = JSON.stringify(JSON.parse(display), null, 2); } catch {}
        bodyEl.textContent = display;
      } else {
        bodyEl.innerHTML = '<span style="color:var(--text-muted)">No response body captured</span>';
      }
    }

    // Request content (headers + body)
    const reqEl = $detail.querySelector(`#logReq_${idx}`);
    if (reqEl) {
      let reqContent = "";
      // URL
      reqContent += `${snap.method} ${snap.url}\n\n`;
      // Headers
      if (snap.headers?.length > 0) {
        snap.headers.forEach(h => {
          reqContent += `${h.name}: ${h.value}\n`;
        });
      }
      // Body
      if (snap.body) {
        reqContent += "\n";
        let bodyDisplay = snap.body;
        try { bodyDisplay = JSON.stringify(JSON.parse(snap.body), null, 2); } catch {}
        reqContent += bodyDisplay;
      }
      reqEl.textContent = reqContent;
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
      if (e.target.closest(".log-replay-btn")) return;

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

  // Bind Inspect button — opens deep inspection overlay
  const btnInspect = $detail.querySelector("#btnInspect");
  if (btnInspect) {
    btnInspect.addEventListener("click", () => openInspector(key));
  }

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
  $composerRespPre._originalText = undefined; // reset search state
  $composerRespPre._originalHTML = undefined;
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

$("btnClear").addEventListener("click", () => {
  state.endpoints.clear();
  state.servers.clear();
  state.securitySchemes = {};
  state.requestCount = 0;
  state.selectedKey = null;
  state.hiddenServers.clear();
  state.logExpanded = false;
  state.logExpandedRows.clear();
  state.selectMode = false;
  state.selectedForExport.clear();
  state.collapsedServers.clear();
  state.endpointFlags.clear();
  state.activeFlagFilter.clear();
  $selectBar.classList.remove("visible");
  $("btnSelectExport").textContent = "☐ Select endpoints";
  closeInspector();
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

/** Endpoints of servers that are not hidden. */
function getVisibleEndpoints() {
  return new Map(
    [...state.endpoints].filter(([, ep]) => !state.hiddenServers.has(ep.baseUrl))
  );
}

function getSelectedEndpoints() {
  return new Map(
    [...state.endpoints].filter(([key]) => state.selectedForExport.has(key))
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
  const doc = buildMaskedExamples(endpoints, { rules: state.sensitiveRules });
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

// Choosing an export closes the menu. Capture phase: a selection export
// disables its own item, so checking after the item's handler ran is too late.
$exportMenu.addEventListener("click", (e) => {
  if (e.target.closest("button.menu-item:not(:disabled)")) setExportMenu(false);
}, true);

/** Run an export of all visible endpoints. */
function exportVisible(exportFn) {
  if (state.endpoints.size === 0) {
    showToast("No endpoints to export");
    return;
  }
  exportFn(getVisibleEndpoints(), `jnator-${today()}`);
}

/** Run an export of the selected endpoints; leaves selection mode once a file is written. */
function exportSelection(exportFn) {
  if (state.selectedForExport.size === 0) {
    showToast("No endpoints selected");
    return;
  }
  try {
    if (exportFn(getSelectedEndpoints(), `jnator-selected-${today()}`)) toggleSelectMode(false);
  } catch (err) {
    console.error("[Jnator] Export of the selection failed:", err);
    showToast("Export failed — check console");
  }
}

$("btnExport").addEventListener("click", () => exportVisible(exportApiDescription));
$("btnExportMasked").addEventListener("click", () => exportVisible(exportMaskedExamples));
$("btnExportOriginals").addEventListener("click", () => exportVisible(exportOriginals));
$("btnExportSelApi").addEventListener("click", () => exportSelection(exportApiDescription));
$("btnExportSelMasked").addEventListener("click", () => exportSelection(exportMaskedExamples));
$("btnExportSelOriginals").addEventListener("click", () => exportSelection(exportOriginals));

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
  for (const id of ["btnExportSelApi", "btnExportSelMasked", "btnExportSelOriginals"]) {
    $(id).disabled = count === 0;
  }
  $("selectionMenuHint").textContent = count === 0
    ? "Use ☐ Select endpoints to pick endpoints"
    : `${count} endpoint${count === 1 ? "" : "s"} selected`;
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

  // textContent is the shown JSON: mark badges are CSS, search marks only wrap text
  if (await copyText(el.textContent)) {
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

function syntaxHighlight(obj) {
  return JSON.stringify(obj, null, 2)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"([^"]+)":/g, '<span style="color:#6cb4ee">"$1"</span>:')
    .replace(/: "([^"]+)"/g, ': <span style="color:#49cc90">"$1"</span>')
    .replace(/: (\d+)/g, ': <span style="color:#fca130">$1</span>')
    .replace(/: (true|false)/g, ': <span style="color:#ff6b6b">$1</span>');
}

// ═══════════════════════════════════════════════════════════════════
// Inspector (Deep Inspection Overlay)
// ═══════════════════════════════════════════════════════════════════

const $inspOverlay = $("inspectorOverlay");
const $inspContent = $("inspContent");
let _inspKey = null;
let _inspTab = "headers";
let _inspSearchText = "";
/** Status code whose latest response the Response tab shows; null = latest snapshot */
let _inspRespStatus = null;

const isInspectorOpen = () => $inspOverlay.classList.contains("open");

/**
 * Show the inspector for an endpoint in the right pane, on `tab` when that
 * tab applies to the endpoint, else on Headers.
 */
function openInspector(endpointKey, tab = "headers") {
  const ep = state.endpoints.get(endpointKey);
  if (!ep) return;

  closeSensitivePicker();
  _inspKey = endpointKey;
  _inspSearchText = "";
  _inspRespStatus = null;

  // Title bar
  const latestSnap = ep.snapshots.length > 0 ? ep.snapshots[ep.snapshots.length - 1] : null;
  const fullUrl = latestSnap?.url || (ep.baseUrl + ep.path);
  const status = latestSnap?.responseStatus || Object.keys(ep.responses)[0] || "—";
  const statusCls = status !== "—" ? `s${String(status)[0]}xx` : "";

  $("inspMethod").textContent = ep.method.toUpperCase();
  $("inspMethod").className = `method-badge ${ep.method}`;
  $("inspMethod").style.fontSize = "12px";
  $("inspUrl").textContent = fullUrl;
  $("inspUrl").title = fullUrl;
  $("inspStatus").textContent = status;
  $("inspStatus").className = `response-status ${statusCls}`;
  $("inspStatus").style.margin = "0";

  // Show/hide Payload tab based on method
  const payloadTab = $("inspTabs").querySelector('[data-tab="payload"]');
  const hasQuery = latestSnap && Object.keys(urlParams(latestSnap.url)).length > 0;
  const hasPayload = Boolean(latestSnap?.body || hasQuery || ["post", "put", "patch"].includes(ep.method));
  payloadTab.style.display = hasPayload ? "" : "none";
  if (tab === "payload" && !hasPayload) tab = "headers";

  $("inspTabs").querySelectorAll(".inspector-tab").forEach(t => {
    t.classList.toggle("active", t.dataset.tab === tab);
  });

  renderInspectorTab(tab);
  $inspOverlay.classList.add("open");
}

function closeInspector() {
  closeSensitivePicker();
  $inspOverlay.classList.remove("open");
  _inspKey = null;
}

function renderInspectorTab(tab) {
  _inspTab = tab;
  const ep = state.endpoints.get(_inspKey);
  if (!ep) return;

  const latestSnap = ep.snapshots.length > 0 ? ep.snapshots[ep.snapshots.length - 1] : null;
  let html = "";

  switch (tab) {
    case "headers":
      html = renderInspHeaders(ep, latestSnap);
      break;
    case "payload":
      html = renderInspPayload(ep, latestSnap);
      break;
    case "response":
      html = renderInspResponse(ep, latestSnap);
      break;
    case "schema":
      html = renderInspSchema(ep);
      break;
  }

  $inspContent.innerHTML = html;

  // Bind reveal toggle buttons for sensitive headers
  $inspContent.querySelectorAll(".insp-reveal-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = btn.dataset.idx;
      const masked = document.getElementById(`inspHdrMasked_${idx}`);
      const real = document.getElementById(`inspHdrReal_${idx}`);
      if (!masked || !real) return;

      const isHidden = real.style.display === "none";
      masked.style.display = isHidden ? "none" : "";
      real.style.display = isHidden ? "" : "none";
      btn.textContent = isHidden ? "🙈" : "👁";
      btn.title = isHidden ? "Hide value" : "Reveal value";
    });
  });

  // Bind search for each tab
  switch (tab) {
    case "response":
      bindInspSearch();
      break;
    case "headers":
      bindUniversalSearch($inspContent, "inspHeadersSearch", () => $("inspHeadersContent"));
      break;
    case "payload":
      bindUniversalSearch($inspContent, "inspPayloadSearch", () => $("inspPayloadContent"));
      break;
    case "schema":
      bindUniversalSearch($inspContent, "inspSchemaSearch", () => $("inspSchemaContent"));
      break;
  }
}

function renderInspHeaders(ep, snap) {
  let html = "";
  html += searchBarHtml("inspHeadersSearch", "Search in headers...", true);
  html += `<div id="inspHeadersContent">`;

  const fullUrl = snap?.url || (ep.baseUrl + ep.path);
  const status = snap?.responseStatus || "—";

  // General
  html += `<div class="insp-section">
    <div class="insp-section-title">▾ General</div>
    <table class="insp-header-table insp-general-table">
      <tr><td>Request URL</td><td>${escHtml(fullUrl)}</td></tr>
      <tr><td>Request Method</td><td>${ep.method.toUpperCase()}</td></tr>
      <tr><td>Status Code</td><td>${status}</td></tr>
      <tr><td>Server</td><td>${escHtml(ep.baseUrl)}</td></tr>
      <tr><td>Requests Observed</td><td>${ep.hitCount}</td></tr>
      ${snap?.timestamp ? `<tr><td>Last Seen</td><td>${new Date(snap.timestamp).toLocaleString()}</td></tr>` : ""}
      ${snap?.responseSize ? `<tr><td>Response Size</td><td>${formatBytes(snap.responseSize)}</td></tr>` : ""}
    </table>
  </div>`;

  // Request Headers
  if (snap?.headers?.length > 0) {
    html += `<div class="insp-section">
      <div class="insp-section-title">▾ Request Headers (${snap.headers.length})</div>
      <table class="insp-header-table">`;
    for (let hi = 0; hi < snap.headers.length; hi++) {
      const h = snap.headers[hi];
      const isSensitive = SENSITIVE_HEADER_NAMES.has(h.name.toLowerCase());
      if (isSensitive) {
        html += `<tr>
          <td>${escHtml(h.name)}</td>
          <td>
            <span class="insp-masked" id="inspHdrMasked_${hi}">${escHtml(maskValue(h.value))}</span>
            <span style="display:none" id="inspHdrReal_${hi}">${escHtml(h.value)}</span>
            <button class="insp-reveal-btn" data-idx="${hi}" title="Reveal value">👁</button>
          </td>
        </tr>`;
      } else {
        html += `<tr><td>${escHtml(h.name)}</td><td>${escHtml(h.value)}</td></tr>`;
      }
    }
    html += `</table></div>`;
  }

  // Response Headers
  if (snap?.responseHeaders?.length > 0) {
    html += `<div class="insp-section">
      <div class="insp-section-title">▾ Response Headers (${snap.responseHeaders.length})</div>
      <table class="insp-header-table">`;
    for (const h of snap.responseHeaders) {
      html += `<tr><td>${escHtml(h.name)}</td><td>${escHtml(h.value)}</td></tr>`;
    }
    html += `</table></div>`;
  }

  if (!snap) {
    html += `<div class="insp-section"><span style="color:var(--text-muted)">No request snapshots captured yet.</span></div>`;
  }

  html += `</div>`;
  return html;
}

function renderInspPayload(ep, snap) {
  let html = "";
  html += searchBarHtml("inspPayloadSearch", "Search in payload...", true);
  html += `<div id="inspPayloadContent">`;

  if (snap?.body) {
    const request = parseRequestBody(snap);
    const parsed = "json" in request ? request.json : request.form;
    if (parsed !== undefined) {
      html += `<div class="insp-section">
        <div class="insp-section-title">Request Body${request.form ? " (form fields)" : ""}</div>
        ${SENS_HINT}
        <pre class="insp-pre json-tree" ${treeAttrs("request", _inspKey, Boolean(request.form))}>${jsonTreeHtml(parsed, "", "", 0, fieldRulesFor(state.sensitiveRules, "request", _inspKey))}</pre>
      </div>`;
    } else {
      html += `<div class="insp-section">
        <div class="insp-section-title">Request Body</div>
        <pre class="insp-pre">${escHtml(snap.body)}</pre>
      </div>`;
    }
  } else {
    html += `<div class="insp-section"><span style="color:var(--text-muted)">No request body captured for this endpoint.</span></div>`;
  }

  // Query params of the latest request; URLs inside values (ReturnUrl) are expanded
  const query = snap ? urlParams(snap.url) : {};
  if (Object.keys(query).length > 0) {
    html += `<div class="insp-section">
      <div class="insp-section-title">Query Parameters</div>
      ${SENS_HINT}
      <pre class="insp-pre json-tree" ${treeAttrs("query", _inspKey, true)}>${jsonTreeHtml(query, "", "", 0, fieldRulesFor(state.sensitiveRules, "query", _inspKey))}</pre>
    </div>`;
  }

  html += `</div>`;
  html += renderSensitiveRulesList();
  return html;
}

function renderInspResponse(ep, snap) {
  let html = "";

  // Search bar
  html += `<div class="insp-search-bar">
    <input type="text" class="insp-search-input" id="inspSearchInput" placeholder="Search in response body..." spellcheck="false" value="${escAttr(_inspSearchText)}">
    <button class="search-nav-btn" id="inspSearchPrev" title="Previous (Shift+Enter)">▲</button>
    <button class="search-nav-btn" id="inspSearchNext" title="Next (Enter)">▼</button>
    <span class="insp-search-count" id="inspSearchCount"></span>
  </div>`;

  // One chip per observed status code; a chip shows the latest response with that status
  const statusCodes = Object.keys(ep.responses).sort();
  const shownStatus = _inspRespStatus ?? (snap ? String(snap.responseStatus) : statusCodes[0]);

  if (statusCodes.length > 1) {
    html += `<div style="margin-bottom:8px">`;
    for (const status of statusCodes) {
      const cls = `s${status[0]}xx${status === shownStatus ? " resp-chip-active" : ""}`;
      html += `<span class="response-status ${cls}" style="cursor:pointer;font-size:10px" data-resp-status="${status}" title="Show the latest ${status} response">${status}</span> `;
    }
    html += `</div>`;
  }

  const respSnap = [...ep.snapshots].reverse().find(s => String(s.responseStatus) === shownStatus);

  if (respSnap?.responseBody) {
    let parsed;
    try { parsed = JSON.parse(respSnap.responseBody); } catch { parsed = undefined; }

    if (parsed === undefined) {
      html += `<pre class="insp-pre" id="inspRespBody">${escHtml(respSnap.responseBody)}</pre>`;
    } else {
      html += SENS_HINT;
      html += `<pre class="insp-pre json-tree" id="inspRespBody" ${treeAttrs("response", _inspKey)}>${jsonTreeHtml(parsed, "", "", 0, fieldRulesFor(state.sensitiveRules, "response", _inspKey))}</pre>`;
    }
  } else if (respSnap) {
    html += `<pre class="insp-pre" id="inspRespBody"><span style="color:var(--text-muted)">Response body not yet captured (will appear on next request)</span></pre>`;
  } else {
    html += `<pre class="insp-pre" id="inspRespBody"><span style="color:var(--text-muted)">No ${escHtml(shownStatus ?? "")} response kept (only the last 20 requests per endpoint are kept)</span></pre>`;
  }

  html += renderSensitiveRulesList();
  return html;
}

// ─── Sensitive field marking ─────────────────────────────────────

const ESC_CHARS = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escText = (s) => String(s).replace(/[&<>"']/g, c => ESC_CHARS[c]);

const SENS_HINT = `<div class="sens-hint">Click a value to give it a category. Masked examples replace every value by its type (<code>&lt;str:8&gt;</code>, <code>&lt;int&gt;</code>); a category is appended (<code>&lt;str:8:name&gt;</code>), OpenAPI gets <code>x-sensitive</code>.</div>`;

/**
 * JSON as HTML laid out like JSON.stringify(value, null, 2), with every
 * primitive in a clickable span carrying its field path and key.
 */
function jsonTreeHtml(value, path, key, indent, fieldRules) {
  if (value === null || typeof value !== "object") {
    const rule = ruleFor(state.sensitiveRules, fieldRules, path, key);
    const type = value === null ? "null" : typeof value;
    const mark = rule
      ? ` data-cat="${escText(rule.id)}" data-scope="${rule.scope}"`
      : "";
    return `<span class="jv jv-${type}" data-path="${escText(path)}" data-key="${escText(key)}"${mark}>${escText(JSON.stringify(value))}</span>`;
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
function renderSensitiveRulesList() {
  const rules = state.sensitiveRules;
  const label = (id) => escText(CATEGORY_BY_ID.get(id).label);
  let rows = "";

  for (const where of BODY_KINDS) {
    for (const [path, id] of Object.entries(fieldRulesFor(rules, where, _inspKey) || {})) {
      rows += `<tr><td>${where}: ${escText(path || "(root)")}</td><td>${label(id)} — this endpoint
        <button class="insp-reveal-btn" data-remove-field="${escText(path)}" data-where="${where}" title="Remove mark">✕</button></td></tr>`;
    }
  }
  for (const [key, id] of Object.entries(rules.keys)) {
    rows += `<tr><td>every "${escText(key)}"</td><td>${label(id)} — all endpoints
      <button class="insp-reveal-btn" data-remove-key="${escText(key)}" title="Remove mark">✕</button></td></tr>`;
  }

  return `<div class="insp-section" style="margin-top:12px">
    <div class="insp-section-title">Sensitive fields
      <span class="sens-actions">
        <button class="btn btn-sm" data-sens-action="export" title="Download all marks as JSON">↓ Export marks</button>
        <button class="btn btn-sm" data-sens-action="import" title="Add marks from a JSON file">↑ Import marks</button>
      </span>
    </div>
    ${rows
      ? `<table class="insp-header-table">${rows}</table>`
      : `<span style="color:var(--text-muted)">No marks for this endpoint yet.</span>`}
  </div>`;
}

function exportSensitiveRules() {
  const plain = JSON.parse(JSON.stringify(state.sensitiveRules));
  downloadJson({ generator: "Jnator sensitive fields", ...plain }, `jnator-sensitive-fields-${today()}.json`);
  showToast("Exported marks");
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
  const count = mergeRules(state.sensitiveRules, data);
  if (count === 0) {
    showToast("No marks found in this file");
    return;
  }
  sensitiveRulesChanged();
  showToast(`Imported ${count} mark${count === 1 ? "" : "s"}`);
});

/** Re-render the views that show marks: the open inspector tab and the detail panel. */
function rerenderMarkedTab() {
  if (_inspKey && (_inspTab === "response" || _inspTab === "payload")) renderInspectorTab(_inspTab);
  if (state.selectedKey && state.endpoints.has(state.selectedKey)) renderDetail(state.selectedKey);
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

const $sensPicker = $("sensitivePicker");
/** @type {{ path: string, key: string, where: import("./lib/sensitive-categories.js").BodyKind, endpointKey: string }|null} */
let _sensTarget = null;

function openSensitivePicker(span) {
  const tree = span.closest("[data-where]");
  const endpointKey = tree.dataset.endpoint;
  if (!state.endpoints.has(endpointKey)) return;

  let value;
  try { value = JSON.parse(span.textContent); } catch { return; }

  const path = span.dataset.path;
  const key = span.dataset.key;
  const where = tree.dataset.where;
  const isParams = tree.dataset.params === "1";
  const rule = ruleFor(state.sensitiveRules, fieldRulesFor(state.sensitiveRules, where, endpointKey), path, key);
  const anonymizer = createAnonymizer();
  const automatic = isParams && typeof value === "string"
    ? anonymizer.anonymizeParamText(value, key)
    : anonymizer.anonymizeValue(value, key);
  const markerValue = isParams && typeof value === "string" ? typedParamValue(value) : value;

  let html = `<div class="sens-picker-title">${where}: ${escText(path || "(root)")}</div>
    <div class="sens-picker-auto">Without a mark: <code>${escText(JSON.stringify(automatic))}</code></div>
    <label class="sens-picker-scope"><input type="checkbox" id="sensScopeKey"
      ${rule?.scope === "key" ? "checked" : ""} ${key ? "" : "disabled"}>
      Every "${escText(key || "—")}" field on all endpoints</label>
    <div class="sens-picker-list">`;
  for (const c of CATEGORIES) {
    const active = rule?.id === c.id ? " active" : "";
    const marker = c.id === "keep" ? "real value" : typeMarker(markerValue, c.id);
    html += `<button class="sens-cat${active}" data-cat="${c.id}">${escText(c.label)}<code>${escText(String(marker))}</code></button>`;
  }
  html += `</div>`;
  if (rule) html += `<button class="sens-cat sens-remove" data-remove>Remove mark</button>`;

  $sensPicker.innerHTML = html;
  $sensPicker.classList.add("open");
  _sensTarget = { path, key, where, endpointKey };

  // Below the value, kept inside the window
  const rect = span.getBoundingClientRect();
  const { offsetWidth: w, offsetHeight: h } = $sensPicker;
  const left = Math.max(8, Math.min(rect.left, window.innerWidth - w - 8));
  const top = rect.bottom + 4 + h > window.innerHeight ? Math.max(8, rect.top - h - 4) : rect.bottom + 4;
  $sensPicker.style.left = `${left}px`;
  $sensPicker.style.top = `${top}px`;
}

function closeSensitivePicker() {
  $sensPicker.classList.remove("open");
  $sensPicker.innerHTML = "";
  _sensTarget = null;
}

$sensPicker.addEventListener("click", (e) => {
  if (!_sensTarget) return;
  const { path, key, where, endpointKey } = _sensTarget;
  const rules = state.sensitiveRules;

  const catBtn = e.target.closest("[data-cat]");
  if (catBtn) {
    if ($("sensScopeKey").checked && key) {
      setKeyRule(rules, key, catBtn.dataset.cat);
      deleteFieldRule(rules, where, endpointKey, path); // a field rule would hide the key rule here
    } else {
      setFieldRule(rules, where, endpointKey, path, catBtn.dataset.cat);
    }
    sensitiveRulesChanged();
    return;
  }

  if (e.target.closest("[data-remove]")) {
    const rule = ruleFor(rules, fieldRulesFor(rules, where, endpointKey), path, key);
    if (rule?.scope === "field") deleteFieldRule(rules, where, endpointKey, path);
    else if (rule?.scope === "key") deleteKeyRule(rules, key);
    sensitiveRulesChanged();
  }
});

$inspContent.addEventListener("click", (e) => {
  const statusChip = e.target.closest("[data-resp-status]");
  if (statusChip) {
    _inspRespStatus = statusChip.dataset.respStatus;
    renderInspectorTab("response");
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
    deleteFieldRule(state.sensitiveRules, removeField.dataset.where, _inspKey, removeField.dataset.removeField);
    sensitiveRulesChanged();
    return;
  }
  const removeKey = e.target.closest("[data-remove-key]");
  if (removeKey) {
    deleteKeyRule(state.sensitiveRules, removeKey.dataset.removeKey);
    sensitiveRulesChanged();
  }
});

// Value clicks in any markable tree (detail panel and inspector) open the picker;
// other clicks outside the picker close it.
document.addEventListener("click", (e) => {
  const valueSpan = e.target.closest(".json-tree .jv");
  if (valueSpan) {
    openSensitivePicker(valueSpan);
    return;
  }
  if (_sensTarget && !e.target.closest("#sensitivePicker")) closeSensitivePicker();
});

function renderInspSchema(ep) {
  let html = "";
  html += searchBarHtml("inspSchemaSearch", "Search in schemas...");
  html += `<div id="inspSchemaContent">`;

  // Request body schema
  if (ep.requestSchema && Object.keys(ep.requestSchema).length > 0) {
    html += `<div class="insp-section">
      <div class="insp-section-title">▾ Request Body Schema</div>
      <div class="insp-pre">${syntaxHighlight(ep.requestSchema)}</div>
    </div>`;
  }

  // Response schemas per status code
  const statusCodes = Object.keys(ep.responses).sort();
  for (const status of statusCodes) {
    const resp = ep.responses[status];
    const cls = `s${status[0]}xx`;
    if (resp.schema && Object.keys(resp.schema).length > 0) {
      html += `<div class="insp-section">
        <div class="insp-section-title">▾ Response Schema — <span class="response-status ${cls}" style="font-size:10px;margin:0">${status}</span> (×${resp.count})</div>
        <div class="insp-pre">${syntaxHighlight(resp.schema)}</div>
      </div>`;
    }
  }

  // Path params
  if (ep.pathParams.length > 0) {
    html += `<div class="insp-section">
      <div class="insp-section-title">▾ Path Parameters</div>
      <table class="insp-header-table">`;
    for (const p of ep.pathParams) {
      html += `<tr><td style="color:var(--accent)">{${escHtml(p.name)}}</td><td>${escHtml(p.schema?.type || "string")} ${p.example ? `— e.g. <span style="color:var(--text-secondary)">${escHtml(p.example)}</span>` : ""}</td></tr>`;
    }
    html += `</table></div>`;
  }

  // Auth
  if (ep.authScheme) {
    html += `<div class="insp-section">
      <div class="insp-section-title">▾ Authentication</div>
      <pre class="insp-pre">${escHtml(JSON.stringify(ep.authScheme, null, 2))}</pre>
    </div>`;
  }

  if (!ep.requestSchema && statusCodes.length === 0 && ep.pathParams.length === 0) {
    html += `<span style="color:var(--text-muted)">No schemas inferred yet.</span>`;
  }

  html += `</div>`;
  return html;
}

function bindInspSearch() {
  const input = $("inspSearchInput");
  const bodyEl = $("inspRespBody");
  const countEl = $("inspSearchCount");
  const prevBtn = $("inspSearchPrev");
  const nextBtn = $("inspSearchNext");
  if (!input || !bodyEl) return;

  // Store original text and markup (clearing the search restores the markup)
  if (bodyEl._originalText === undefined) {
    bodyEl._originalText = bodyEl.textContent;
    bodyEl._originalHTML = bodyEl.innerHTML;
  }

  // If there was a previous search, re-apply
  if (_inspSearchText) {
    input.value = _inspSearchText;
    searchHighlight(bodyEl, countEl, _inspSearchText);
  }

  input.addEventListener("input", () => {
    const query = input.value.trim();
    _inspSearchText = query;
    bodyEl._searchIdx = 0;
    searchHighlight(bodyEl, countEl, query);
  });

  // Enter = next, Shift+Enter = prev
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      const query = input.value.trim();
      if (query) searchNav(bodyEl, countEl, query, e.shiftKey ? "prev" : "next");
    }
  });

  // ▲/▼ buttons
  if (prevBtn) prevBtn.addEventListener("click", () => {
    const query = input.value.trim();
    if (query) searchNav(bodyEl, countEl, query, "prev");
  });
  if (nextBtn) nextBtn.addEventListener("click", () => {
    const query = input.value.trim();
    if (query) searchNav(bodyEl, countEl, query, "next");
  });

  // Focus the search input
  input.focus();
}

function maskValue(value) {
  if (!value || value.length <= 12) return "••••••••";
  return value.slice(0, 8) + "••••" + value.slice(-4);
}

// Inspector tab switching
$("inspTabs").addEventListener("click", (e) => {
  const tab = e.target.closest(".inspector-tab");
  if (!tab) return;
  $("inspTabs").querySelectorAll(".inspector-tab").forEach(t => {
    t.classList.toggle("active", t === tab);
  });
  renderInspectorTab(tab.dataset.tab);
});

// Inspector close
$("inspClose").addEventListener("click", closeInspector);
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || !isInspectorOpen()) return;
  // Dialogs above the inspector handle their own Escape
  if ($overlay.classList.contains("open") || $markOverlay.classList.contains("open")) return;
  if (_sensTarget) closeSensitivePicker();
  else closeInspector();
});

// Inspector Edit & Resend button
$("inspEditResend").addEventListener("click", () => {
  const ep = state.endpoints.get(_inspKey);
  if (!ep) return;
  closeInspector();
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

// ═══════════════════════════════════════════════════════════════════
// Shared Search Engine (used by quick view + inspector)
// ═══════════════════════════════════════════════════════════════════

/**
 * Highlights all matches in a body element and enables navigation.
 * Stores _originalText, _originalHTML, _searchIdx, _searchTotal on the element.
 * Restores original HTML (preserving syntax colors) when search is cleared.
 */
function searchHighlight(bodyEl, countEl, query) {
  if (!bodyEl) return;

  // Store originals on first use
  if (bodyEl._originalText === undefined) {
    bodyEl._originalText = bodyEl.textContent;
    bodyEl._originalHTML = bodyEl.innerHTML;
  }

  // Clear case
  if (!query) {
    bodyEl.innerHTML = bodyEl._originalHTML; // restores syntax colors
    bodyEl._searchIdx = -1;
    bodyEl._searchTotal = 0;
    if (countEl) countEl.textContent = "";
    return;
  }

  const text = bodyEl._originalText;
  const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const regex = new RegExp(escaped, "gi");

  const allMatches = [];
  let m;
  while ((m = regex.exec(text)) !== null) allMatches.push(m.index);

  bodyEl._searchTotal = allMatches.length;

  if (allMatches.length === 0) {
    bodyEl.innerHTML = bodyEl._originalHTML;
    bodyEl._searchIdx = -1;
    if (countEl) countEl.textContent = "0 results";
    return;
  }

  if (bodyEl._searchIdx === undefined || bodyEl._searchIdx < 0) bodyEl._searchIdx = 0;
  if (bodyEl._searchIdx >= allMatches.length) bodyEl._searchIdx = 0;

  const safeChars = { "&": "&amp;", "<": "&lt;", ">": "&gt;" };
  const esc = (s) => s.replace(/[&<>]/g, c => safeChars[c]);
  let html = "";
  let lastIdx = 0;

  allMatches.forEach((matchStart, i) => {
    const matchEnd = matchStart + query.length;
    html += esc(text.slice(lastIdx, matchStart));
    const cls = i === bodyEl._searchIdx ? "search-hit current" : "search-hit";
    html += `<mark class="${cls}" data-match-idx="${i}">${esc(text.slice(matchStart, matchEnd))}</mark>`;
    lastIdx = matchEnd;
  });
  html += esc(text.slice(lastIdx));

  bodyEl.innerHTML = html;
  if (countEl) countEl.textContent = `${bodyEl._searchIdx + 1} of ${allMatches.length}`;

  const currentMark = bodyEl.querySelector("mark.current");
  if (currentMark) currentMark.scrollIntoView({ behavior: "smooth", block: "center" });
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
