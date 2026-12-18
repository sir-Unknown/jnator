import { test } from "node:test";
import assert from "node:assert/strict";
import { summarizePrivacy, overviewValues } from "../lib/privacy-overview.js";
import { emptyRules, setFieldRule, setKeyRule, addCategory, setValueRule } from "../lib/sensitive-categories.js";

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
  assert.deepEqual(report.filtered.map(row => [row.path, row.categoryId, row.marker, row.source]), [
    ["people[].full_name", "name", "<str:8:name>", "automatic"],
    ["recordId", custom.id, `<int:${custom.id}>`, "marked"], ["phone", "phone", null, "automatic"],
    ["password", "secret", "<secret>", "automatic"], ["auth", "secret", "<secret>", "automatic"]
  ]);
  assert.deepEqual(report.potential, [], "nothing is left to suggest here");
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
  assert.ok(report.filtered.some(row => row.where === "request" && row.path === "phone" && row.params && row.marker === "<int:phone>" && row.source === "automatic"));
  assert.ok(report.filtered.some(row => row.where === "query" && row.path === "ReturnUrl.query.email" && row.categoryId === "email" && row.source === "automatic"));
  assert.ok(report.filtered.some(row => row.where === "query" && row.path === "ReturnUrl.query.accountId" && row.marker === "<int:id>"));
  assert.ok(report.filtered.some(row => row.where === "request" && row.path === "password" && row.source === "automatic"));
});

test("URL keys are not suggestions, while deliberate URL marks and nested query secrets remain", () => {
  const rules = emptyRules();
  const endpoint = { snapshots: [snapshot({
    url: "https://example.test", baseUri: "/api", nextLink: "/next", href: "/record"
  })] };
  assert.deepEqual(summarizePrivacy(endpoint, endpointKey, rules), { filtered: [], potential: [] });
  setFieldRule(rules, "response", endpointKey, "url", "url");
  assert.equal(summarizePrivacy(endpoint, endpointKey, rules).filtered[0].categoryId, "url");
  endpoint.snapshots.push({
    ...endpoint.snapshots[0],
    url: "https://api.example.test/records?ReturnUrl=" + encodeURIComponent("/callback?token=private&email=user@example.test")
  });
  const report = summarizePrivacy(endpoint, endpointKey, rules);
  assert.ok(report.filtered.some(row => row.path === "ReturnUrl.query.token" && row.categoryId === "secret"));
  assert.ok(report.filtered.some(row => row.path === "ReturnUrl.query.email" && row.source === "automatic"));
  assert.ok(!report.potential.some(row => row.path.endsWith(".url")));
});

test("overview value inspection browses grouped occurrences without changing samples or rules", () => {
  const rules = emptyRules();
  const endpoint = { snapshots: [
    snapshot({ people: [{ name: "First" }, { name: "" }, { name: null }], auth: { token: "secret" } }),
    snapshot({ people: [{ name: "Last" }] })
  ] };
  const report = summarizePrivacy(endpoint, endpointKey, rules);
  const names = report.potential.find(row => row.path === "people[].name");
  assert.equal(names.count, 4);
  assert.deepEqual([...overviewValues(endpoint, names, emptyRules())], ["First", "", null, "Last"]);
  const secret = report.filtered.find(row => row.path === "auth");
  assert.deepEqual([...overviewValues(endpoint, secret, emptyRules())], [{ token: "secret" }]);
  assert.equal(secret.sample, null, "the summary itself must not hold the secret object");
  assert.deepEqual(summarizePrivacy(endpoint, endpointKey, rules), report);
});

test("overview value inspection handles form, query, primitive and dynamic-key paths", () => {
  const endpoint = { snapshots: [{
    url: "https://api.example.test/records?email=one@example.test&email=two@example.test",
    headers: [{ name: "Content-Type", value: "application/x-www-form-urlencoded" }],
    body: "phone=1&phone=2", responseBody: JSON.stringify({ "2026-01-01": { name: "First" }, "2026-01-02": { name: "Second" } })
  }] };
  const report = summarizePrivacy(endpoint, endpointKey, emptyRules());
  const names = report.potential.find(row => row.path === "*.name");
  assert.deepEqual([...overviewValues(endpoint, names, emptyRules())], ["First", "Second"]);
  assert.deepEqual([...overviewValues(endpoint, { where: "request", path: "phone[]" }, emptyRules())], ["1", "2"]);
  assert.deepEqual([...overviewValues(endpoint, { where: "query", path: "email[]" }, emptyRules())], ["one@example.test", "two@example.test"]);
  const primitive = { snapshots: [snapshot(0), snapshot(false), snapshot(null), snapshot("")] };
  assert.deepEqual([...overviewValues(primitive, { where: "response", path: "" }, emptyRules())], [0, false, null, ""]);
});

test("overview separates an exact-value mark from the rest of the same field", () => {
  const rules = emptyRules();
  setValueRule(rules, "Acme", "organization");
  const endpoint = { snapshots: [snapshot({ people: [{ name: "Acme" }, { name: "Acme" }, { name: "Other" }] })] };
  const report = summarizePrivacy(endpoint, endpointKey, rules);
  const marked = report.filtered.find(row => row.path === "people[].name");
  assert.deepEqual([marked.categoryId, marked.count, marked.valueKey, marked.marker], ["organization", 2, "Acme", "<str:4:organization>"]);
  const rest = report.potential.find(row => row.path === "people[].name");
  assert.equal(rest.count, 1);
  assert.deepEqual([...overviewValues(endpoint, marked, rules)], ["Acme", "Acme"]);
  assert.deepEqual([...overviewValues(endpoint, rest, rules)], ["Other"]);

  setValueRule(rules, "Other", "keep");
  assert.equal(summarizePrivacy(endpoint, endpointKey, rules).potential.length, 0, "a kept value is not suggested");
});

test("overview updates when a response arrives and handles empty and primitive responses", () => {
  const rules = emptyRules();
  const pending = { url: "https://api.example.test/records", headers: [], responseBody: null };
  const endpoint = { snapshots: [pending] };
  assert.deepEqual(summarizePrivacy(endpoint, endpointKey, rules), { filtered: [], potential: [] });
  pending.responseBody = JSON.stringify({ email_address: "private@example.test", displayName: "", unrelated: 5 });
  assert.deepEqual(summarizePrivacy(endpoint, endpointKey, rules).potential, [], "an email and a name need no suggestion");
  assert.deepEqual(summarizePrivacy(endpoint, endpointKey, rules).filtered.map(row => [row.path, row.source]),
    [["email_address", "automatic"], ["displayName", "automatic"]]);
  setFieldRule(rules, "response", endpointKey, "email_address", "text");
  const marked = summarizePrivacy(endpoint, endpointKey, rules).filtered.find(row => row.path === "email_address");
  assert.deepEqual([marked.marker, marked.source], ["<email:text>", "marked"], "a mark of the user replaces the automatic one");
  const primitive = { snapshots: [snapshot("private")] };
  setFieldRule(rules, "response", endpointKey, "", "text");
  assert.equal(summarizePrivacy(primitive, endpointKey, rules).filtered[0].marker, "<str:7:text>");
  assert.deepEqual(summarizePrivacy({ snapshots: [] }, endpointKey, rules), { filtered: [], potential: [] });
});
