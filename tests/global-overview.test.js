import { test } from "node:test";
import assert from "node:assert/strict";
import { summarizeAll } from "../lib/global-overview.js";
import { emptyRules, setFieldRule, setKeyRule, setValueRule, addCategory } from "../lib/sensitive-categories.js";

function endpoint(path, response, { baseUrl = "https://api.example.test", hitCount = 1 } = {}) {
  return {
    method: "get", path, baseUrl, hitCount,
    snapshots: [{ url: `${baseUrl}${path}`, headers: [], body: null, responseBody: JSON.stringify(response) }]
  };
}

const endpoints = () => new Map([
  ["get /a", endpoint("/a", { email: "a@sample.example", name: "A", password: "x", status: "OPEN" }, { hitCount: 3 })],
  ["get /b", endpoint("/b", { items: [{ email: "b@sample.example" }, { email: "c@sample.example" }], phone: "1" }, { baseUrl: "https://other.example.test" })],
  ["get /c", endpoint("/c", { status: "OPEN" })]
]);

test("keys are aggregated across endpoints and endpoints are ranked by what needs attention", () => {
  const report = summarizeAll(endpoints(), emptyRules());
  assert.deepEqual(report.keys.map(k => [k.key, k.categoryId, k.endpoints, k.count]), [
    ["name", "name", 1, 1]
  ]);
  assert.deepEqual(report.automaticKeys.map(k => [k.key, k.categoryId, k.endpoints, k.count]), [
    ["email", "email", 2, 3], ["password", "secret", 1, 1], ["phone", "phone", 1, 1]
  ]);
  assert.deepEqual(report.endpoints.map(e => [e.endpoint.path, e.suggestions, e.automatic, e.marked]), [
    ["/a", 1, 2, 0], ["/b", 0, 2, 0], ["/c", 0, 0, 0]
  ]);
  assert.deepEqual(report.totals, { endpoints: 3, servers: 2, requests: 5, fieldMarks: 0, nameMarks: 0, valueMarks: 0, categories: 0 });
});

test("marks move keys out of the suggestions and are counted", () => {
  const rules = emptyRules();
  setKeyRule(rules, "email", "email");
  setFieldRule(rules, "response", "get /a", "name", "name");
  setValueRule(rules, "1", "text");
  addCategory(rules, "Mine");
  const report = summarizeAll(endpoints(), rules);
  assert.deepEqual(report.keys.map(k => k.key), []);
  const a = report.endpoints.find(e => e.endpointKey === "get /a");
  assert.deepEqual([a.marked, a.suggestions], [2, 0]);
  assert.deepEqual([report.totals.fieldMarks, report.totals.nameMarks, report.totals.valueMarks, report.totals.categories], [1, 1, 1, 1]);
  assert.equal(summarizeAll(new Map(), emptyRules()).totals.endpoints, 0);
});
