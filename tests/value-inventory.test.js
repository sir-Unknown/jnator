import { test } from "node:test";
import assert from "node:assert/strict";
import { collectValues, groupValues, classifyValue } from "../lib/value-inventory.js";
import { emptyRules, setFieldRule, setKeyRule, setValueRule } from "../lib/sensitive-categories.js";

function endpoint(snapshots) {
  return { method: "get", path: "/x", snapshots: snapshots.map(({ url = "https://api.example.test/x", request, response }) => ({
    url, headers: [{ name: "Content-Type", value: "application/json" }],
    body: request === undefined ? null : JSON.stringify(request),
    responseBody: response === undefined ? null : JSON.stringify(response)
  })) };
}

const endpoints = () => new Map([
  ["get /users", endpoint([
    { url: "https://api.example.test/users?owner=Jan%20Jansen", response: { name: "Jan Jansen", email: "jan@sample.example", age: 40, active: true, nick: "", gone: null, password: "geheim" } },
    { response: { name: "Jan Jansen", email: "other@sample.example", age: 40 } }
  ])],
  ["post /posts", endpoint([{ request: { author: "Jan Jansen", link: "https://files.example.test/a/Jan%20Jansen?id=7" }, response: { id: "6f9619ff-8b86-d011-b42d-00c04fc964ff", day: "2026-05-01" } }])]
]);

test("values are flattened and deduplicated with counts, places and the field name they mostly occur under", () => {
  const { values, automaticSecrets } = collectValues(endpoints(), emptyRules());
  const jan = values.find(v => v.text === "Jan Jansen");
  assert.equal(jan.count, 4);
  assert.equal(jan.name, "name", "response name (2) beats author and owner (1 each)");
  assert.deepEqual(jan.fields, ["response: name", "query: owner", "request: author"]);
  assert.equal(values.find(v => v.text === "40").count, 2, "numbers are listed by their text");
  assert.equal(new Set(values.map(v => v.text)).size, values.length, "each value once");
  assert.deepEqual(values.map(v => v.count), [...values.map(v => v.count)].sort((a, b) => b - a), "most frequent first");

  for (const unmarkable of ["true", "false", "", "null"]) assert.ok(!values.some(v => v.text === unmarkable), unmarkable);
  assert.ok(!values.some(v => v.text === "geheim"), "secrets by field name are never listed");
  assert.equal(automaticSecrets, 1);
});

test("the scope can be limited to one endpoint", () => {
  const only = collectValues(endpoints(), emptyRules(), { endpointKey: "post /posts" }).values;
  assert.ok(only.some(v => v.text === "Jan Jansen" && v.count === 1));
  assert.ok(!only.some(v => v.text === "jan@sample.example"));
});

test("URL values can be split so their parts are listed and merge with equal whole values", () => {
  const plain = collectValues(endpoints(), emptyRules()).values;
  assert.ok(!plain.some(v => v.text === "files.example.test"));
  assert.equal(plain.find(v => v.text.startsWith("https://files")).type, "URL");

  const split = collectValues(endpoints(), emptyRules(), { splitUrls: true }).values;
  const host = split.find(v => v.text === "files.example.test");
  assert.deepEqual([host.type, host.name, host.count], ["URL part", "URL host", 1]);
  const jan = split.find(v => v.text === "Jan Jansen");
  assert.equal(jan.count, 5, "the decoded path segment counts with the whole values");
  assert.equal(jan.type, "text");
  assert.ok(split.some(v => v.text === "7" && v.name === "URL query parameter value"));
});

test("marked values report how they are marked", () => {
  const rules = emptyRules();
  setValueRule(rules, "Jan Jansen", "name");
  setKeyRule(rules, "email", "email");
  setFieldRule(rules, "response", "get /users", "age", "text");
  const values = collectValues(endpoints(), rules).values;
  const jan = values.find(v => v.text === "Jan Jansen");
  assert.deepEqual([jan.exact, jan.ruled], ["name", 0]);
  const email = values.find(v => v.text === "jan@sample.example");
  assert.deepEqual([email.exact, email.ruled], [undefined, 1]);
  assert.equal(values.find(v => v.text === "40").ruled, 2);
  assert.equal(values.find(v => v.text === "7")?.ruled ?? 0, 0);
});

test("a group knows the real field name a name mark can use; URL parts and unnamed values have none", () => {
  const rules = emptyRules();
  const withParts = collectValues(endpoints(), rules, { splitUrls: true }).values;
  assert.equal(withParts.find(v => v.text === "jan@sample.example").nameKind, "field");
  assert.equal(withParts.find(v => v.text === "files.example.test").nameKind, "url-part");
  const jan = withParts.find(v => v.text === "Jan Jansen");
  assert.equal(jan.nameKind, "field", "a real field name wins over the URL part the same text also is");
  assert.equal(jan.name, "name");

  const byField = groupValues(withParts, "field");
  assert.equal(byField.find(g => g.label === "email").key, "email");
  assert.equal(byField.find(g => g.label === "URL host").key, null);
  assert.deepEqual(byField.filter(g => g.key === null).map(g => g.label).every(label => label.startsWith("URL ") || label === "(no field name)"), true);
  assert.ok(groupValues(withParts, "type").every(g => g.key === null));
  assert.equal(groupValues(withParts, "none")[0].key, null);
});

test("values are classified by shape and grouped by field name, type or not at all", () => {
  const kinds = { "a@b.example": "email address", "6f9619ff-8b86-d011-b42d-00c04fc964ff": "UUID", "2026-05-01": "date", "2026-05-01T10:00:00Z": "date",
    "12": "number", "1.5": "number", "https://x.example/p": "URL", "/api/v1": "URL", "Jan": "text", "": "text" };
  for (const [text, kind] of Object.entries(kinds)) assert.equal(classifyValue(text), kind, text);
  assert.equal(classifyValue(5), "number");

  const { values } = collectValues(endpoints(), emptyRules());
  assert.deepEqual(groupValues(values, "field").map(g => g.label), [...groupValues(values, "field").map(g => g.label)].sort((a, b) => a.localeCompare(b)));
  assert.deepEqual(groupValues(values, "field").find(g => g.label === "email").values.map(v => v.text).sort(), ["jan@sample.example", "other@sample.example"]);
  assert.deepEqual(groupValues(values, "type").find(g => g.label === "email address").values.length, 2);
  const flat = groupValues(values, "none");
  assert.equal(flat.length, 1);
  assert.equal(flat[0].values, values);
});
