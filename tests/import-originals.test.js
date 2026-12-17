import { test } from "node:test";
import assert from "node:assert/strict";
import { importKind, importProblem, harEntriesFromOriginals, ORIGINALS_GENERATOR } from "../lib/import-originals.js";
import {
  emptyRules, mergeRules, setFieldRule, setKeyRule, setValueRule, addCategory, exportableRules, hasExportableRules,
  categoriesFor, categoryColor
} from "../lib/sensitive-categories.js";
import { buildOriginals, buildMaskedExamples, parseRequestBody } from "../lib/masked-examples.js";
import { normalizePath, extractBaseUrl } from "../lib/normalizer.js";

const API = "https://api.example.test";

/** Endpoints built from HAR-like entries the way the panel's processEntry builds them. */
function ingest(entries) {
  const endpoints = new Map();
  for (const entry of entries) {
    const url = new URL(entry.request.url);
    const { normalized } = normalizePath(url.pathname);
    const key = `${entry.request.method.toLowerCase()} ${normalized}`;
    if (!endpoints.has(key)) {
      endpoints.set(key, { path: normalized, method: entry.request.method.toLowerCase(), baseUrl: extractBaseUrl(entry.request.url), snapshots: [] });
    }
    const snapshot = {
      url: entry.request.url, method: entry.request.method, headers: entry.request.headers,
      body: entry.request.postData?.text || null, responseStatus: entry.response.status,
      responseHeaders: entry.response.headers, responseBody: null, timestamp: Date.parse(entry.startedDateTime)
    };
    endpoints.get(key).snapshots.push(snapshot);
    entry.getContent((content) => { if (content) snapshot.responseBody = content; });
  }
  return endpoints;
}

const json = { name: "Content-Type", value: "application/json" };
const form = { name: "Content-Type", value: "application/x-www-form-urlencoded" };
const html = { name: "Content-Type", value: "text/html; charset=utf-8" };

function original() {
  return ingest([
    { startedDateTime: "2026-05-01T10:00:00.000Z", request: { url: `${API}/users/42?q=a%20b&x=1&x=2`, method: "GET", headers: [{ name: "Authorization", value: "Bearer t0k" }] },
      response: { status: 200, headers: [json], content: { size: 1 } }, getContent: cb => cb(JSON.stringify({ id: 42, name: "Jan", list: [1, null, "x"] })) },
    { startedDateTime: "2026-05-01T10:00:01.000Z", request: { url: `${API}/posts`, method: "POST", headers: [json], postData: { text: JSON.stringify({ title: "Hi", tags: ["a"] }) } },
      response: { status: 201, headers: [json], content: { size: 1 } }, getContent: cb => cb("true") },
    { startedDateTime: "2026-05-01T10:00:02.000Z", request: { url: `${API}/login?ReturnUrl=${encodeURIComponent("/cb?client_id=x&scope=a%20b")}`, method: "POST", headers: [form], postData: { text: "Username=jan&Password=geheim&ReturnUrl=%2Fcb%3Fclient_id%3Dx" } },
      response: { status: 200, headers: [html], content: { size: 1 } }, getContent: cb => cb("<html>login</html>") },
    { startedDateTime: "2026-05-01T10:00:03.000Z", request: { url: `${API}/raw`, method: "PUT", headers: [{ name: "Content-Type", value: "text/plain" }], postData: { text: "plain body" } },
      response: { status: 204, headers: [], content: { size: 0 } }, getContent: cb => cb(null) }
  ]);
}

test("an original export is accepted; masked, marks and unknown files are refused with a pointer", () => {
  const doc = buildOriginals(original());
  assert.equal(doc.generator, ORIGINALS_GENERATOR);
  assert.equal(importProblem(doc), null);
  assert.match(importProblem(buildMaskedExamples(original())), /masked export.*original\.json/);
  assert.match(importProblem({ generator: "Jnator sensitive fields", keys: {} }), /\*\.original\.json or a marks file/);
  for (const bad of [null, [], "text", 5, {}, { generator: ORIGINALS_GENERATOR }, { generator: ORIGINALS_GENERATOR, examples: {} }]) {
    assert.ok(importProblem(bad), JSON.stringify(bad));
  }
  assert.match(importProblem({ generator: ORIGINALS_GENERATOR, examples: new Array(20001).fill({}) }), /Too many/);
});

test("files are told apart by the generator Jnator writes, so the toolbar can route them", () => {
  assert.equal(importKind(buildOriginals(original())), "originals");
  assert.equal(importKind({ generator: "Jnator sensitive fields", keys: {} }), "marks");
  for (const other of [buildMaskedExamples(original()), { openapi: "3.0.3" }, { keys: {} }, null, [], "x", 5]) {
    assert.equal(importKind(other), "other", JSON.stringify(other)?.slice(0, 40));
  }
});

test("a marks file round-trips field marks, name marks and custom categories, and never holds exact values", () => {
  const rules = emptyRules();
  const custom = addCategory(rules, "Internal code");
  setFieldRule(rules, "response", "get /users/{id}", "displayName", "name");
  setFieldRule(rules, "request", "post /posts", "tags[].label", custom.id);
  setFieldRule(rules, "query", "get /users/{id}", "q", "keep");
  setKeyRule(rules, "email", "email");
  setValueRule(rules, "Jan Jansen", "name");
  assert.ok(hasExportableRules(rules));

  const file = JSON.parse(JSON.stringify({ generator: "Jnator sensitive fields", ...exportableRules(rules) }));
  assert.equal(importKind(file), "marks");
  assert.ok(!JSON.stringify(file).includes("Jan Jansen") && !("values" in file));

  const fresh = emptyRules();
  assert.equal(mergeRules(fresh, file), 4);
  const { values: _kept, ...shareable } = JSON.parse(JSON.stringify(rules));
  assert.deepEqual(JSON.parse(JSON.stringify(fresh)), { ...shareable, values: {} });
  // importing again replaces the same marks and adds nothing new
  assert.equal(mergeRules(fresh, file), 4);
  assert.equal(fresh.categories.length, 1);
});

test("every category has its own colour, stable by id, for built-in and custom categories alike", () => {
  const rules = emptyRules();
  const custom = [addCategory(rules, "Internal code"), addCategory(rules, "Medical"), addCategory(rules, "Financial data")];
  const colours = categoriesFor(rules).map(c => categoryColor(c.id));
  for (const colour of colours) assert.match(colour, /^\d{1,3} \d{1,3}% \d{1,3}%$/);
  assert.equal(categoryColor("name"), categoryColor("name"), "stable");
  assert.equal(categoryColor(custom[0].id), categoryColor(custom[0].id), "stable for custom ids");

  const builtIns = categoriesFor(emptyRules()).filter(c => c.id !== "keep");
  const hues = builtIns.map(c => Number(categoryColor(c.id).split(" ")[0]));
  assert.equal(new Set(hues).size, builtIns.length, "built-in hues are all different");
  const sorted = [...hues].sort((a, b) => a - b);
  for (let i = 1; i < sorted.length; i++) assert.ok(sorted[i] - sorted[i - 1] >= 20, "and at least 20 degrees apart");
  assert.ok(Number(categoryColor("secret").split(" ")[0]) >= 340, "secret is red");
  assert.match(categoryColor("keep"), / 12% /, "not sensitive is a quiet grey, unlike any hue");
  assert.notEqual(categoryColor(custom[0].id), categoryColor(custom[1].id));
  assert.ok(Number(categoryColor("custom-x").split(" ")[0]) < 360, "custom hues stay in range");
});

test("hasExportableRules is false for nothing and for exact values alone, true for any shareable mark or category", () => {
  const rules = emptyRules();
  assert.equal(hasExportableRules(rules), false);
  setValueRule(rules, "Jan Jansen", "name");
  assert.equal(hasExportableRules(rules), false, "exact values are real data and are never exported");
  addCategory(rules, "Mine");
  assert.equal(hasExportableRules(rules), true, "a custom category alone is worth saving");
  const keys = emptyRules();
  setKeyRule(keys, "email", "email");
  assert.equal(hasExportableRules(keys), true);
  const fields = emptyRules();
  setFieldRule(fields, "request", "post /a", "x", "secret");
  assert.equal(hasExportableRules(fields), true);
});

test("importing an original export restores the same originals and masked examples", () => {
  const before = original();
  const doc = JSON.parse(JSON.stringify(buildOriginals(before)));
  const { entries, skipped } = harEntriesFromOriginals(doc);
  assert.equal(skipped, 0);
  assert.equal(entries.length, doc.examples.length);

  const after = ingest(entries);
  const again = JSON.parse(JSON.stringify(buildOriginals(after)));
  const strip = ({ requestHeaders, ...rest }) => rest;
  assert.deepEqual(again.examples.map(strip), doc.examples.map(strip));
  assert.deepEqual(again.examples.map(e => e.requestHeaders), doc.examples.map(e => e.requestHeaders));
  assert.deepEqual(JSON.parse(JSON.stringify(buildMaskedExamples(after))), JSON.parse(JSON.stringify(buildMaskedExamples(before))));
});

test("request bodies, forms, pages, empty bodies and capture times survive the round trip", () => {
  const doc = JSON.parse(JSON.stringify(buildOriginals(original())));
  const { entries } = harEntriesFromOriginals(doc);
  const byPath = path => entries.find(e => new URL(e.request.url).pathname === path);

  assert.equal(byPath("/posts").request.postData.text, JSON.stringify({ title: "Hi", tags: ["a"] }));
  assert.equal(byPath("/raw").request.postData.text, "plain body");
  assert.equal(byPath("/users/42").request.postData, undefined);
  const login = byPath("/login");
  assert.deepEqual(parseRequestBody({ body: login.request.postData.text, headers: login.request.headers }).form.Username, "jan");
  assert.equal(login.request.postData.text, "Username=jan&Password=geheim&ReturnUrl=%2Fcb%3Fclient_id%3Dx", "an expanded ReturnUrl is written back as one value");

  let content;
  byPath("/login").getContent(c => { content = c; });
  assert.equal(content, "<html>login</html>");
  byPath("/raw").getContent(c => { content = c; });
  assert.equal(content, null);
  assert.deepEqual(byPath("/users/42").request.queryString, [{ name: "q", value: "a b" }, { name: "x", value: "1" }, { name: "x", value: "2" }]);
  assert.equal(byPath("/users/42").request.headers[0].value, "Bearer t0k");
  assert.deepEqual(entries.map(e => e.startedDateTime), doc.examples.map(e => e.capturedAt));
  assert.equal(byPath("/users/42").request.url, `${API}/users/42?q=a%20b&x=1&x=2`, "the URL text is kept as exported");
});

test("unusable examples are skipped and counted, and the rest is imported", () => {
  const doc = JSON.parse(JSON.stringify(buildOriginals(original())));
  doc.examples.push({ url: "not a url", method: "GET", status: 200 }, { url: `${API}/x`, method: 5, status: 200 },
    { url: `${API}/x`, method: "GET", status: "200" }, null, { url: `${API}/ok`, method: "GET", status: 200, capturedAt: "nonsense" });
  const { entries, skipped } = harEntriesFromOriginals(doc);
  assert.equal(skipped, 4);
  assert.equal(entries.length, doc.examples.length - 4);
  const ok = entries.at(-1);
  assert.ok(!Number.isNaN(Date.parse(ok.startedDateTime)), "a missing capture time becomes now");
  assert.deepEqual(ok.request.headers, []);
});
