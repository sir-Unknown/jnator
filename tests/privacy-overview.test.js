import { test } from "node:test";
import assert from "node:assert/strict";
import { summarizePrivacy } from "../lib/privacy-overview.js";
import { emptyRules, setFieldRule, setKeyRule, addCategory } from "../lib/sensitive-categories.js";

const endpointKey = "get /records";
const snapshot = body => ({ url: "https://api.example.test/records", responseBody: JSON.stringify(body), headers: [] });

test("overview groups repeated field paths and separates hints from applied and automatic filtering", () => {
  const rules = emptyRules();
  const custom = addCategory(rules, "Internal identifier");
  setKeyRule(rules, "recordId", custom.id);
  setFieldRule(rules, "response", endpointKey, "status", "keep");
  setFieldRule(rules, "response", endpointKey, "people[].email", "keep");
  const before = JSON.stringify(rules);
  const endpoint = { snapshots: [snapshot({
    people: Array.from({ length: 1000 }, (_, i) => ({ email: `person${i}@example.test`, full_name: `Person ${i}` })),
    recordId: 42, status: "PUBLIC", phone: null, password: "never display",
    auth: { name: "Never suggest inside automatically filtered objects" }, safeCounter: 5
  })] };
  const report = summarizePrivacy(endpoint, endpointKey, rules);
  assert.deepEqual(report.filtered.map(row => [row.path, row.categoryId, row.marker]), [
    ["recordId", custom.id, `<int:${custom.id}>`], ["password", "secret", "<secret>"], ["auth", "secret", "<secret>"]
  ]);
  assert.deepEqual(report.potential.map(row => [row.path, row.categoryId, row.count]), [
    ["people[].full_name", "name", 1000], ["phone", "phone", 1]
  ]);
  assert.equal(report.filtered.find(row => row.path === "auth").editable, false);
  assert.equal(report.filtered.find(row => row.path === "auth").sample, null);
  assert.equal(JSON.stringify(rules), before, "suggestions must not apply rules");
});

test("overview includes form and nested query fields and uses parameter type markers", () => {
  const rules = emptyRules();
  setKeyRule(rules, "accountId", "id");
  const endpoint = { snapshots: [{
    url: "https://api.example.test/records?ReturnUrl=" + encodeURIComponent("/callback?email=user@example.test&accountId=123"),
    headers: [{ name: "Content-Type", value: "application/x-www-form-urlencoded" }],
    body: "phone=123456&password=private", responseBody: "<html>not JSON</html>"
  }] };
  const report = summarizePrivacy(endpoint, endpointKey, rules);
  assert.ok(report.potential.some(row => row.where === "request" && row.path === "phone" && row.params && row.marker === "<int>"));
  assert.ok(report.potential.some(row => row.where === "query" && row.path === "ReturnUrl.query.email" && row.categoryId === "email"));
  assert.ok(report.filtered.some(row => row.where === "query" && row.path === "ReturnUrl.query.accountId" && row.marker === "<int:id>"));
  assert.ok(report.filtered.some(row => row.where === "request" && row.path === "password" && row.source === "automatic"));
});

test("overview updates when a response arrives and handles empty and primitive responses", () => {
  const rules = emptyRules();
  const pending = { url: "https://api.example.test/records", headers: [], responseBody: null };
  const endpoint = { snapshots: [pending] };
  assert.deepEqual(summarizePrivacy(endpoint, endpointKey, rules), { filtered: [], potential: [] });
  pending.responseBody = JSON.stringify({ email_address: "private@example.test", displayName: "", unrelated: 5 });
  assert.deepEqual(summarizePrivacy(endpoint, endpointKey, rules).potential.map(row => row.path), ["email_address", "displayName"]);
  setFieldRule(rules, "response", endpointKey, "email_address", "email");
  assert.equal(summarizePrivacy(endpoint, endpointKey, rules).filtered[0].marker, "<str:20:email>");
  const primitive = { snapshots: [snapshot("private")] };
  setFieldRule(rules, "response", endpointKey, "", "text");
  assert.equal(summarizePrivacy(primitive, endpointKey, rules).filtered[0].marker, "<str:7:text>");
  assert.deepEqual(summarizePrivacy({ snapshots: [] }, endpointKey, rules), { filtered: [], potential: [] });
});
