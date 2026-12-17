import { test } from "node:test";
import assert from "node:assert/strict";
import { collectValues, groupValues, rankValues, paginate, classifyValue } from "../lib/value-inventory.js";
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

test("values can be ordered with the personal-looking field names first, before any limit applies", () => {
  const response = {
    status: "open", note: "plain",
    people: Array.from({ length: 6 }, (_, i) => ({ role: `role-${i}`, accountName: `acct-${i}`, phoneNumber: `+31 6 0000000${i}`, mail: `p${i}@sample.example` })),
    contact: "someone@sample.example", ref: "6f9619ff-8b86-d011-b42d-00c04fc964ff", zeta: "z", alpha: "a"
  };
  const { values } = collectValues(new Map([["get /x", endpoint([{ response }])]]), emptyRules());
  assert.equal(values.find(v => v.text === "acct-0").hint, "username");
  assert.equal(values.find(v => v.text === "+31 6 00000001").hint, "phone");
  assert.equal(values.find(v => v.text === "someone@sample.example").hint, "email", "the shape fills in for an unclear name");
  assert.equal(values.find(v => v.text === "6f9619ff-8b86-d011-b42d-00c04fc964ff").hint, "id");
  assert.equal(values.find(v => v.text === "role-0").hint, null);

  const az = groupValues(values, "field", "az").map(g => g.label);
  assert.deepEqual(az, [...az].sort((a, b) => a.localeCompare(b)), "A–Z is the plain alphabetical order");

  const ranked = rankValues(values, "sensitive");
  assert.equal(ranked.length, values.length);
  assert.deepEqual(rankValues(values, "az"), values);
  const sensitive = groupValues(ranked, "field", "sensitive");
  const labels = sensitive.map(g => g.label);
  assert.deepEqual(labels, ["accountName", "contact", "mail", "phoneNumber", "ref", "alpha", "note", "role", "status", "zeta"],
    "contact data first (alphabetical among equals), then identifiers, then the names that suggest nothing, alphabetically");
  assert.deepEqual(sensitive.map(g => g.hint), ["username", "email", "email", "phone", "id", null, null, null, null, null]);
  assert.equal(sensitive.find(g => g.label === "role").hint, null);
  // ranking keeps frequency as the tie-breaker inside a group and does not lose values
  assert.equal(sensitive.reduce((n, g) => n + g.values.length, 0), values.length);
  assert.ok(sensitive.find(g => g.label === "mail").values.every(v => v.hint === "email"));
});

test("hints are per field name, shown only when grouping by field name; other groupings still sort by their strongest value", () => {
  const { values } = collectValues(new Map([["get /x", endpoint([{ response: { alpha: "a", email: "p@sample.example", count: 3 } }])]]), emptyRules());
  assert.equal(groupValues(values, "type", "sensitive")[0].hint, null, "no hint for type groups");
  assert.equal(groupValues(values, "type", "sensitive")[0].label, "email address", "the type group holding the email comes first");
  assert.deepEqual(groupValues(values, "none", "sensitive").map(g => g.hint), [null]);
  assert.equal(groupValues([], "field", "sensitive").length, 0);
  const { values: parts } = collectValues(new Map([["get /x", endpoint([{ response: { link: "https://files.example.test/a?mail=x" } }])]]), emptyRules(), { splitUrls: true });
  assert.ok(groupValues(parts, "field", "sensitive").filter(g => g.label.startsWith("URL ")).every(g => g.hint === null), "URL parts carry no name hint");
});

test("pages hold a fixed number of values still to review; marked ones do not count and never leave a gap", () => {
  const group = (label, n, doneFrom = Infinity) => ({ label, values: Array.from({ length: n }, (_, i) => ({ id: `${label}${i}`, done: i >= doneFrom })) });
  const done = v => v.done;
  assert.deepEqual(paginate([], done, 3), []);
  assert.deepEqual(paginate([group("a", 0)], done, 3), []);

  const pages = paginate([group("a", 4), group("b", 5)], done, 3);
  assert.deepEqual(pages.map(p => p.map(s => `${s.group.label}:${s.values.length}${s.continued ? "+" : ""}`)),
    [["a:3"], ["a:1+", "b:2"], ["b:3+"]], "a group continues on the next page and says so");
  assert.equal(pages.flat().reduce((n, s) => n + s.values.length, 0), 9, "no value is lost or listed twice");
  assert.deepEqual(pages.flatMap(p => p.flatMap(s => s.values.map(v => v.id))), ["a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3", "b4"], "order is kept");

  // marked values (done) do not use up a page, so the page fills up with values to review
  const marked = paginate([group("a", 5, 1), group("b", 5)], done, 4); // a0 to review, a1..a4 marked
  assert.deepEqual(marked.map(p => p.map(s => s.values.map(v => v.id).join(","))), [["a0,a1,a2,a3,a4", "b0,b1,b2"], ["b3,b4"]],
    "the marked rows of a stay on page 1, and page 1 still gets four values to review");
  // a page is full only when the next value needs review
  const tail = paginate([group("a", 3), group("b", 2, 0)], done, 3);
  assert.deepEqual(tail.map(p => p.flatMap(s => s.values.map(v => v.id))), [["a0", "a1", "a2", "b0", "b1"]], "trailing marked values join the last page");

  // a page of nothing but marked values is capped, so a huge marked group does not make one huge page
  const all = paginate([group("m", 7, 0)], done, 2);
  assert.deepEqual(all.map(p => p.reduce((n, s) => n + s.values.length, 0)), [4, 3]);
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
