/**
 * Privacy guarantees of the exports: no observed value reaches the OpenAPI
 * document or the masked examples, except what a user marks "keep".
 *
 * Run with `node --test` (no dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { normalizePath, parseQueryParams, extractBaseUrl } from "../lib/normalizer.js";
import { inferSchema, mergeSchemas } from "../lib/schema-inference.js";
import { generateSpec } from "../lib/openapi-generator.js";
import { buildMaskedExamples, buildOriginals } from "../lib/masked-examples.js";
import { shouldCapture } from "../lib/security-filters.js";
import { findValueMatches } from "../lib/value-search.js";
import { urlTokens, urlParts } from "../lib/url-parts.js";
import {
  emptyRules, mergeRules, setFieldRule, setKeyRule, typeMarker, addCategory, categoriesFor, categoryById,
  setValueRule, deleteValueRule, ruleFor, fieldRulesFor, exportableRules, annotateSchema
} from "../lib/sensitive-categories.js";

const API = "https://api.example.test";

/** Endpoint map built the way panel.js processEntry builds it. */
function capture(requests) {
  const endpoints = new Map();
  let timestamp = Date.UTC(2026, 0, 1);

  for (const {
    method = "get", url, status = 200, response, responseText, responseHeaders = [], request,
    contentType = "application/json"
  } of requests) {
    const parsedUrl = new URL(url);
    const { normalized, params } = normalizePath(parsedUrl.pathname);
    const key = `${method} ${normalized}`;
    if (!endpoints.has(key)) {
      endpoints.set(key, {
        path: normalized, method, baseUrl: extractBaseUrl(url), pathParams: params,
        queryParams: [], requestSchema: null, responses: {}, snapshots: []
      });
    }
    const ep = endpoints.get(key);
    const query = [...parsedUrl.searchParams].map(([name, value]) => ({ name, value }));
    for (const qp of parseQueryParams(query)) {
      if (!ep.queryParams.some(p => p.name === qp.name)) ep.queryParams.push(qp);
    }
    if (request !== undefined && contentType === "application/json") {
      const schema = inferSchema(request);
      ep.requestSchema = ep.requestSchema ? mergeSchemas(ep.requestSchema, schema) : schema;
    }
    const resp = (ep.responses[status] ??= { schema: null, count: 0 });
    resp.count++;
    if (response !== undefined) {
      const schema = inferSchema(response);
      resp.schema = resp.schema ? mergeSchemas(resp.schema, schema) : schema;
    }
    const body = request === undefined ? null
      : contentType === "application/json" ? JSON.stringify(request) : request;
    ep.snapshots.push({
      url, method: method.toUpperCase(), headers: [{ name: "Content-Type", value: contentType }], body,
      responseStatus: status, responseHeaders,
      responseBody: response !== undefined ? JSON.stringify(response) : responseText ?? null,
      timestamp: timestamp += 1000
    });
  }
  return endpoints;
}

const SECRET_VALUES = ["Jan Jansen", "jan@sample.example", "Example Corp", "Projectday", "4242424", "987654", "geheim", "0.73", "2026-11-05"];

const user = {
  id: 4242424, displayName: "Jan Jansen", email: "jan@sample.example", password: "geheim",
  ratio: 0.73, active: true, avatar: null, nickname: "",
  roles: [{ type: 3, organization: { id: 987654, name: "Example Corp" } }],
  attendance: { "2026-11-05": "present" }
};

function sampleEndpoints() {
  return capture([
    { url: `${API}/api/users/4242424?q=Jan%20Jansen`, response: user },
    { url: `${API}/api/organizations/987654/posts`, response: { totalCount: 1, values: [{ id: 1, title: "Projectday", body: null }] } },
    { method: "post", url: `${API}/api/posts`, request: { title: "Projectday", organizationId: 987654 }, status: 201, response: { id: 5 } },
    { method: "post", url: `${API}/oauth/token`, request: "username=jan&password=geheim", contentType: "application/x-www-form-urlencoded", response: { access_token: "eyJ.a.b", expires_in: 3600 } }
  ]);
}

/** What a consumer gets: the downloaded JSON (example objects have no prototype). */
const asJson = (value) => JSON.parse(JSON.stringify(value));

function assertNoSecrets(doc) {
  const text = JSON.stringify(doc);
  for (const value of SECRET_VALUES) assert.ok(!text.includes(value), `leaked ${value}`);
}

test("OpenAPI export holds no observed values", () => {
  const spec = generateSpec({ endpoints: sampleEndpoints(), servers: { [API]: 4 }, securitySchemes: {} });
  assertNoSecrets(spec);
  assert.ok(!JSON.stringify(spec).includes('"example"'));
});

test("schema marks nullable fields and keeps required to keys present in every sample", () => {
  const schema = mergeSchemas(inferSchema({ a: "x", b: null }), inferSchema({ a: null }));
  assert.deepEqual(schema.properties.a.type, ["string", "null"]);
  assert.deepEqual(schema.required, ["a"]);
});

test("masked examples replace values by type markers and keep null and empty strings", () => {
  const doc = buildMaskedExamples(sampleEndpoints(), { linkIds: false });
  assertNoSecrets(doc);

  const userExample = doc.examples.find(f => f.path === "/api/users/{userId}");
  assert.equal(userExample.url, `${API}/api/users/<int>`);
  assert.deepEqual(asJson(userExample.query), { q: "<str:10>" });
  assert.deepEqual(asJson(userExample.responseBody), {
    id: "<int>", displayName: "<str:10:name>", email: "<email>", password: "<secret>",
    ratio: "<float>", active: "<bool>", avatar: null, nickname: "",
    roles: [{ type: 3, organization: { id: "<int>", name: "<str:12>" } }],
    attendance: { "<date>": "<str:7>" }
  });

  const token = doc.examples.find(f => f.path === "/oauth/token");
  assert.deepEqual(asJson(token.requestForm), { username: "<str:3:username>", password: "<secret>" });
  assert.equal(token.responseBody.access_token, "<secret>");
});

test("a person's name is masked without a mark, and every mark of the user wins over that", () => {
  const people = capture([{
    url: `${API}/api/people`, method: "post", request: { firstName: "Jan", last_name: "Jansen", name: "Example School", flag: true },
    response: { firstName: "Jan", list: [{ parentName: "Piet" }], ownerName: { nested: "x" }, name: "Example School", note: null, displayName: null }
  }]);
  const body = (rules) => asJson(buildMaskedExamples(people, { rules, linkIds: false }).examples[0]);

  const plain = body(emptyRules());
  assert.deepEqual(plain.requestBody, { firstName: "<str:3:name>", last_name: "<str:6:name>", name: "<str:14>", flag: "<bool>" });
  assert.equal(plain.responseBody.list[0].parentName, "<str:4:name>");
  assert.equal(plain.responseBody.displayName, null, "null stays as it is");
  assert.deepEqual(plain.responseBody.ownerName, { nested: "<str:1>" }, "an object is not masked as a whole by its name");
  assert.equal(plain.responseBody.name, "<str:14>", "a bare name is only a suggestion");

  const kept = emptyRules();
  setKeyRule(kept, "firstName", "keep");
  assert.equal(body(kept).requestBody.firstName, "Jan", "Not sensitive for the field name");
  const field = emptyRules();
  setFieldRule(field, "response", "post /api/people", "firstName", "text");
  assert.equal(body(field).responseBody.firstName, "<str:3:text>", "a field mark replaces the automatic category");
  assert.equal(body(field).requestBody.firstName, "<str:3:name>", "and only for that field");
  const exact = emptyRules();
  setValueRule(exact, "Jan", "keep");
  assert.equal(body(exact).requestBody.firstName, "Jan", "a kept exact value is shown");

  const spec = generateSpec({ endpoints: people, servers: { [API]: 1 }, securitySchemes: {}, rules: emptyRules() });
  const schema = spec.paths["/api/people"].post.responses["200"].content["application/json"].schema;
  assert.equal(schema.properties.firstName["x-sensitive"], "name");
  assert.equal(schema.properties.list.items.properties.parentName["x-sensitive"], "name");
  assert.equal(schema.properties.ownerName["x-sensitive"], undefined, "not on an object");
  assert.equal(schema.properties.name["x-sensitive"], undefined);
  const withKeep = generateSpec({ endpoints: people, servers: { [API]: 1 }, securitySchemes: {}, rules: kept });
  assert.equal(withKeep.paths["/api/people"].post.responses["200"].content["application/json"].schema.properties.firstName["x-sensitive"], undefined);
  assert.equal(Object.keys(emptyRules().keys).length, 0, "an automatic mark is never stored, so it is not in an exported marks file");
});

test("email, phone, postal address and date of birth are masked by field name, and Not sensitive shows them", () => {
  const endpoints = capture([{
    url: `${API}/api/contacts?email=jan%40sample.example&postcode=1234%20AB&city=Utrecht`,
    response: {
      email: "jan@sample.example", mobile: "0612345678", phone: null, street: "Main Street 1", postalCode: "1234 AB",
      birthDate: "1990-05-17", birthYear: 1990, address: { city: "Utrecht", street: "Side Road" }, isMobile: true, city: "Utrecht",
      ipAddress: "192.168.1.20", clientIp: "2001:db8::1", userName: "jan", accountName: "jan.j", login: "jan", zip: "1234",
      latitude: 52.0907, longitude: "5.1214"
    }
  }]);
  const example = (rules) => asJson(buildMaskedExamples(endpoints, { rules, linkIds: false }).examples[0]);

  const plain = example(emptyRules());
  assert.deepEqual(plain.responseBody, {
    email: "<email>", mobile: "<str:10:phone>", phone: null, street: "<str:13:address>", postalCode: "<str:7:address>",
    birthDate: "<date:birthdate>", birthYear: "<int:birthdate>", address: { city: "<str:7>", street: "<str:9:address>" },
    isMobile: "<bool>", city: "<str:7>", ipAddress: "<ipv4:ip>", clientIp: "<ipv6:ip>", userName: "<str:3:username>",
    accountName: "<str:5:username>", login: "<str:3>", zip: "<str:4>", latitude: "<float:address>", longitude: "<str:6:address>"
  });
  assert.deepEqual(plain.query, { email: "<email>", postcode: "<str:7:address>", city: "<str:7>" });

  const rules = emptyRules();
  setKeyRule(rules, "birthYear", "keep");
  setKeyRule(rules, "street", "keep");
  const shown = example(rules).responseBody;
  assert.equal(shown.birthYear, 1990);
  assert.equal(shown.street, "Main Street 1");
  assert.equal(shown.address.street, "Side Road", "Not sensitive applies to every field with that name");
  assert.equal(shown.postalCode, "<str:7:address>", "and only to that name");

  const spec = generateSpec({ endpoints, servers: { [API]: 1 }, securitySchemes: {}, rules: emptyRules() });
  const op = spec.paths["/api/contacts"].get;
  const props = op.responses["200"].content["application/json"].schema.properties;
  assert.deepEqual(["email", "mobile", "street", "postalCode", "birthDate", "city", "ipAddress", "userName", "longitude", "login"].map(key => props[key]["x-sensitive"]),
    ["email", "phone", "address", "address", "birthdate", undefined, "ip", "username", "address", undefined]);
  assert.equal(props.address["x-sensitive"], undefined, "the object itself is not marked, its fields are");
  assert.deepEqual(op.parameters.map(p => [p.name, p["x-sensitive"]]), [["email", "email"], ["postcode", "address"], ["city", undefined]]);
});

test("marks append the category, keep real values, and apply to request and response bodies", () => {
  const rules = emptyRules();
  setFieldRule(rules, "response", "get /api/users/{userId}", "displayName", "name");
  setFieldRule(rules, "response", "get /api/users/{userId}", "roles[].type", "keep");
  setFieldRule(rules, "request", "post /api/posts", "title", "text");
  setKeyRule(rules, "q", "name");

  const endpoints = sampleEndpoints();
  const doc = buildMaskedExamples(endpoints, { rules, linkIds: false });
  const userExample = doc.examples.find(f => f.path === "/api/users/{userId}");
  assert.equal(userExample.responseBody.displayName, "<str:10:name>");
  assert.equal(userExample.responseBody.roles[0].type, 3);
  assert.deepEqual(asJson(userExample.query), { q: "<str:10:name>" });

  const post = doc.examples.find(f => f.path === "/api/posts");
  assert.deepEqual(asJson(post.requestBody), { title: "<str:10:text>", organizationId: "<int>" });

  const spec = generateSpec({ endpoints, servers: { [API]: 4 }, securitySchemes: {}, rules });
  const userSchema = spec.paths["/api/users/{userId}"].get.responses["200"].content["application/json"].schema;
  assert.equal(userSchema.properties.displayName["x-sensitive"], "name");
  const postSchema = spec.paths["/api/posts"].post.requestBody.content["application/json"].schema;
  assert.equal(postSchema.properties.title["x-sensitive"], "text");
});

test("originals match the masked examples one to one and hold the real requests and responses", () => {
  const endpoints = sampleEndpoints();
  const examples = buildMaskedExamples(endpoints).examples;
  const originals = buildOriginals(endpoints).examples;

  assert.equal(originals.length, examples.length);
  originals.forEach((original, i) => {
    assert.equal(original.path, examples[i].path);
    assert.equal(original.status, examples[i].status);
  });
  assert.deepEqual(originals.find(o => o.path === "/api/users/{userId}").responseBody, user);

  const token = originals.find(o => o.path === "/oauth/token");
  assert.deepEqual(asJson(token.requestForm), { username: "jan", password: "geheim" }, "nothing redacted");
  assert.deepEqual(token.requestHeaders, [{ name: "Content-Type", value: "application/x-www-form-urlencoded" }]);
  assert.equal(token.responseBody.access_token, "eyJ.a.b");
  assert.deepEqual(originals.find(o => o.path === "/api/posts").requestBody, { title: "Projectday", organizationId: 987654 });
});

test("imported marks drop unknown categories and treat any field name as data", () => {
  const raw = JSON.parse(`{
    "response": { "get /a": { "name": "name", "x": "no-such-category" } },
    "request": { "post /a": { "__proto__": "secret" } },
    "keys": { "constructor": "keep", "y": 42 }
  }`);
  const rules = emptyRules();
  assert.equal(mergeRules(rules, raw), 3);
  // JSON.parse, not an object literal: a literal "__proto__" key would set the prototype
  assert.deepEqual(JSON.parse(JSON.stringify(rules)), JSON.parse(`{
    "response": { "get /a": { "name": "name" } },
    "request": { "post /a": { "__proto__": "secret" } },
    "query": {},
    "keys": { "constructor": "keep" },
    "values": {},
    "categories": []
  }`));
  assert.equal(mergeRules(rules, { keys: { title: "text" } }), 1);
  assert.equal(mergeRules(rules, "not rules"), 0);
});

test("custom categories round-trip with marks and work in masked and OpenAPI exports", () => {
  const rules = emptyRules();
  const category = addCategory(rules, " Financial data ");
  assert.equal(addCategory(rules, "financial DATA").id, category.id);
  setFieldRule(rules, "response", "post /records", "value", category.id);
  setFieldRule(rules, "request", "post /records", "value", category.id);
  setKeyRule(rules, "account", category.id);

  const imported = emptyRules();
  assert.equal(mergeRules(imported, asJson(rules)), 3);
  assert.equal(categoryById(imported, category.id).label, "Financial data");
  assert.equal(setKeyRule(emptyRules(), "account", category.id), false, "definitions stay session-local");
  const endpoints = capture([{ method: "post", url: `${API}/records?account=123`, request: { value: "private" }, response: { value: "private" } }]);
  const example = buildMaskedExamples(endpoints, { rules: imported }).examples[0];
  assert.equal(example.responseBody.value, `<str:7:${category.id}>`);
  assert.equal(example.requestBody.value, `<str:7:${category.id}>`);
  assert.equal(example.query.account, `<int:${category.id}>`);
  const spec = generateSpec({ endpoints, servers: { [API]: 1 }, securitySchemes: {}, rules: imported });
  assert.equal(spec.paths["/records"].post.responses["200"].content["application/json"].schema.properties.value["x-sensitive"], category.id);
});

test("imported custom category id conflicts do not change existing marks", () => {
  const rules = emptyRules();
  const existing = addCategory(rules, "Medical");
  setKeyRule(rules, "old", existing.id);
  const imported = {
    categories: [{ id: existing.id, label: "Financial" }],
    keys: { incoming: existing.id }
  };
  assert.equal(mergeRules(rules, imported), 1);
  assert.equal(categoryById(rules, rules.keys.old).label, "Medical");
  assert.equal(categoryById(rules, rules.keys.incoming).label, "Financial");
  assert.notEqual(rules.keys.old, rules.keys.incoming);
});

test("category definitions validate names, keep built-ins intact and support category-only imports", () => {
  const rules = emptyRules();
  assert.throws(() => addCategory(rules, "   "), /1–80/);
  assert.throws(() => addCategory(rules, "a".repeat(81)), /1–80/);
  assert.equal(addCategory(rules, "organization").id, "organization");
  const unicode = addCategory(rules, "Patiëntnummer");
  assert.equal(typeMarker("private", unicode.id), `<str:7:${unicode.id}>`);
  assert.equal(mergeRules(rules, {
    categories: [
      { id: "name", label: "Override" },
      { id: "custom-<unsafe>", label: "Unsafe" },
      { id: "custom-record", label: "Record" }
    ],
    keys: { bad: "custom-<unsafe>", record: "custom-record" }
  }), 1);
  assert.equal(categoryById(rules, "name").label, "Person name");
  assert.equal(categoryById(rules, "custom-record").label, "Record");
  assert.equal(rules.keys.bad, undefined);
  const only = emptyRules();
  assert.equal(mergeRules(only, { categories: [{ id: "custom-only", label: "Only category" }] }), 0);
  assert.ok(categoriesFor(only).some(category => category.label === "Only category"));
});

test("URLs split into markable parts that rebuild the original text", () => {
  const url = "https://user:pa%20ss@Files.Example.test:8443/a/Jan%20Jansen//x.png?id=7&flag&t=a%3Db#section";
  assert.equal(urlTokens(url).map(t => t.raw).join(""), url);
  assert.deepEqual(urlParts(url).map(p => [p.kind, p.text]), [
    ["user", "user"], ["password", "pa ss"], ["host", "Files.Example.test"], ["port", "8443"],
    ["path", "a"], ["path", "Jan Jansen"], ["path", "x.png"],
    ["query-name", "id"], ["query-value", "7"], ["query-name", "flag"], ["query-name", "t"], ["query-value", "a=b"],
    ["fragment", "section"]
  ]);

  const forms = {
    "/connect/cb?client_id=x#a=1&b=2": [["path", "connect"], ["path", "cb"], ["query-name", "client_id"], ["query-value", "x"],
      ["fragment-name", "a"], ["fragment-value", "1"], ["fragment-name", "b"], ["fragment-value", "2"]],
    "//cdn.example.test/p": [["host", "cdn.example.test"], ["path", "p"]],
    "mailto:jan@sample.example?subject=Hi": [["opaque", "jan@sample.example"], ["query-name", "subject"], ["query-value", "Hi"]],
    "http://[::1]:8080/p": [["host", "[::1]"], ["port", "8080"], ["path", "p"]],
    "file:///etc/hosts": [["path", "etc"], ["path", "hosts"]]
  };
  for (const [text, expected] of Object.entries(forms)) {
    assert.equal(urlTokens(text).map(t => t.raw).join(""), text, text);
    assert.deepEqual(urlParts(text).map(p => [p.kind, p.text]), expected, text);
  }
  for (const text of ["Note: see below", "12:30", "plain", "", "/", "a b/c", "ab:cd", "javascript:alert(1)", "x".repeat(3000), null, 5]) {
    assert.equal(urlTokens(text), null, String(text).slice(0, 20));
  }
});

test("rule precedence: field, then exact value, then key; a kept value never unmasks a secret key", () => {
  const rules = emptyRules();
  setKeyRule(rules, "Name", "name");
  assert.equal(setValueRule(rules, "Example Corp", "organization"), true);
  assert.deepEqual(ruleFor(rules, undefined, "a.Name", "Name", "Example Corp"), { id: "organization", scope: "value" });
  assert.equal(ruleFor(rules, undefined, "a.Name", "Name", "Someone").scope, "key");
  setFieldRule(rules, "response", "get /x", "a.Name", "text");
  assert.equal(ruleFor(rules, fieldRulesFor(rules, "response", "get /x"), "a.Name", "Name", "Example Corp").scope, "field");

  for (const unmarkable of [null, true, "", {}, [], NaN, "x".repeat(501)]) {
    assert.equal(setValueRule(rules, unmarkable, "name"), false, String(unmarkable).slice(0, 10));
  }
  assert.equal(setValueRule(rules, "x", "no-such-category"), false);
  setValueRule(rules, 123, "id");
  assert.equal(ruleFor(rules, undefined, "", "", "123").id, "id", "123 and \"123\" are one value");

  setValueRule(rules, "admin", "keep");
  assert.equal(ruleFor(rules, undefined, "password", "password", "admin"), null);
  assert.equal(ruleFor(rules, undefined, "role", "role", "admin").id, "keep");
  deleteValueRule(rules, "admin");
  assert.equal(ruleFor(rules, undefined, "role", "role", "admin"), null);
});

test("an exact value is marked in every key, body kind and endpoint, and only when it matches fully", () => {
  const rules = emptyRules();
  setValueRule(rules, "Jan Jansen", "name");
  setValueRule(rules, 4242424, "id");
  const endpoints = capture([
    { url: `${API}/a?owner=Jan%20Jansen&n=4242424`, response: { displayName: "Jan Jansen", other: "Jan Jansenn", list: ["Jan Jansen", "x"], id: 4242424, idText: "4242424" } },
    { method: "post", url: `${API}/b`, request: { author: "Jan Jansen", note: "Jan Jansen wrote" }, response: { ok: true } },
    { method: "post", url: `${API}/c`, contentType: "application/x-www-form-urlencoded", request: "who=Jan%20Jansen&n=1", response: { ok: true } }
  ]);
  const doc = buildMaskedExamples(endpoints, { rules, linkIds: false });
  const [a, b, c] = ["/a", "/b", "/c"].map(path => doc.examples.find(e => e.path === path));
  assert.deepEqual(asJson(a.query), { owner: "<str:10:name>", n: "<int:id>" });
  assert.deepEqual(asJson(a.responseBody), {
    displayName: "<str:10:name>", other: "<str:11>", list: ["<str:10:name>", "<str:1>"], id: "<int:id>", idText: "<str:7:id>"
  });
  assert.deepEqual(asJson(b.requestBody), { author: "<str:10:name>", note: "<str:16>" });
  assert.deepEqual(asJson(c.requestForm), { who: "<str:10:name>", n: "<int>" });
  assert.ok(!/Jan|4242424/.test(JSON.stringify(doc)));
  assert.equal(buildOriginals(endpoints).examples.find(e => e.path === "/a").responseBody.displayName, "Jan Jansen");
});

test("marked URL parts are replaced in URL values; other parts are masked by type and kept parts stay", () => {
  const rules = emptyRules();
  setValueRule(rules, "files.example.test", "organization");
  setValueRule(rules, "Jan Jansen", "name");
  setValueRule(rules, "token-value-1", "secret");
  setValueRule(rules, "avatars", "keep");
  const url = "https://files.example.test/avatars/Jan%20Jansen/photo.png?token=token-value-1&size=64#top";
  const endpoints = capture([
    {
      url: `${API}/u?redirect_uri=${encodeURIComponent("https://files.example.test/a")}`,
      response: { avatar: url, other: "https://other.example.test/x", plain: "no url", password: "https://files.example.test/x" }
    },
    { url: "https://files.example.test/docs/Jan%20Jansen/profile", response: { ok: true } }
  ]);
  const doc = buildMaskedExamples(endpoints, { rules });
  const api = doc.examples.find(e => e.path === "/u");
  const files = doc.examples.find(e => e.path.startsWith("/docs"));
  assert.equal(files.path, "/docs/<str:10:name>/profile");
  assert.deepEqual(asJson(api.responseBody), {
    avatar: "https://<str:18:organization>/avatars/<str:10:name>/photo.png?token=<secret>&size=<int>#<str:3>",
    other: "https://other.example.test/x", plain: "<str:6>", password: "<secret>"
  });
  assert.equal(api.query.redirect_uri, "https://<str:18:organization>/a");
  assert.equal(files.url, "https://<str:18:organization>/docs/<str:10:name>/profile");
  assert.deepEqual(doc.servers, [API, "https://<str:18:organization>"]);
  assert.ok(!/files\.example|Jansen|token-value/.test(JSON.stringify(doc).replace(/avatars/g, "")));
});

test("absolute URLs keep their structure readable: static parts stay, data is masked; it can be switched off", () => {
  const rules = emptyRules();
  setKeyRule(rules, "email", "email");
  const url = "https://user:pw@cdn.example.test:8443/files/6f9619ff-8b86-d011-b42d-00c04fc964ff/photo.png?size=64&sig=abcdefghijklmnop&flag&email=jan%40sample.example&access_token=t0k#frag";
  const endpoints = capture([{ url: `${API}/u`, response: { avatar: url, path: "/just/a/path", mail: "mailto:jan@sample.example", text: "see https://cdn.example.test/x now", empty: "https://" } }]);
  const body = options => buildMaskedExamples(endpoints, { linkIds: false, ...options }).examples[0].responseBody;
  assert.deepEqual(asJson(body({ rules })), {
    avatar: "https://<str:4>:<secret>@cdn.example.test:8443/files/<uuid>/photo.png?size=<int>&sig=<str:16>&flag&email=<email>&access_token=<secret>#<str:4>",
    path: "<str:12>", mail: "<str:25:email>", text: "<str:34>", empty: "https://"
  });
  assert.equal(body({ urlStructure: false }).avatar, `<str:${url.length}>`);
  assert.ok(body({ rules, linkIds: true }).avatar.includes("/files/<uuid#1>/"));
  assert.ok(!/jan|abcdefghijklmnop|6f9619ff|pw@|t0k/.test(JSON.stringify(body({ rules }))));
});

test("exact-value marks are never exported or imported, and drop matching inferred enums", () => {
  const rules = emptyRules();
  setValueRule(rules, "Jan Jansen", "name");
  setKeyRule(rules, "email", "email");
  assert.deepEqual(asJson(exportableRules(rules)).keys, { email: "email" });
  assert.ok(!("values" in exportableRules(rules)));
  assert.ok(!JSON.stringify(exportableRules(rules)).includes("Jan"));

  const fresh = emptyRules();
  assert.equal(mergeRules(fresh, { values: { "Jan Jansen": "name" }, keys: { email: "email" } }), 1);
  assert.deepEqual(Object.keys(fresh.values), []);

  const schema = { type: "string", enum: ["PARENT", "CHILD"] };
  setValueRule(rules, "PARENT", "text");
  assert.deepEqual(annotateSchema(schema, rules, undefined).enum, ["CHILD"]);
  setValueRule(rules, "CHILD", "text");
  assert.ok(!("enum" in annotateSchema(schema, rules, undefined)));
  assert.deepEqual(schema.enum, ["PARENT", "CHILD"], "input schema is not changed");
});

test("anti-forgery tokens are secrets, PKCE code_challenge is not, and random state never becomes an enum", () => {
  const body = {
    __RequestVerificationToken: "CfDJ8AbCdEf", antiForgeryToken: "x", csrfmiddlewaretoken: "y", authenticity_token: "z",
    code_verifier: "verifier", code_challenge: "test_challenge_0123456789abcdefghijklmnopqr", code_challenge_method: "S256",
    state: "0123456789abcdef0123456789abcdef", postState: "PUBLISHED", status: "in_progress", type: "PARENT",
    nested: { __RequestVerificationToken: { value: "object token" } }
  };
  const endpoints = capture([{ method: "post", url: `${API}/login`, request: body, response: body }]);
  const masked = buildMaskedExamples(endpoints).examples[0].requestBody;
  for (const key of ["__RequestVerificationToken", "antiForgeryToken", "csrfmiddlewaretoken", "authenticity_token", "code_verifier"]) {
    assert.equal(masked[key], "<secret>", key);
  }
  assert.equal(masked.nested.__RequestVerificationToken, "<secret>");
  assert.equal(masked.code_challenge, "<str:43>");
  assert.equal(masked.code_challenge_method, "<str:4>");

  const props = inferSchema(body).properties;
  assert.equal(props.state.enum, undefined, "random OAuth state is not an enum");
  assert.deepEqual(props.postState.enum, ["PUBLISHED"]);
  assert.deepEqual(props.status.enum, ["in_progress"]);
  assert.deepEqual(props.type.enum, ["PARENT"]);
  assert.equal(props.code_challenge.enum, undefined);
  const schemaText = JSON.stringify(props);
  for (const value of ["CfDJ8AbCdEf", "0123456789abcdef0123456789abcdef", "test_challenge_0123456789abcdefghijklmnopqr"]) {
    assert.ok(!schemaText.includes(value), `schema leaked ${value}`);
  }
});

test("login flow: pages and redirects are captured, ReturnUrl is expanded, codes stay out", () => {
  const LOGIN = "https://login.example.test";
  const returnUrl = "/connect/authorize/callback?client_id=eu.app&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback.html&scope=openid%20api&code_challenge=abc123";
  const loginUrl = `${LOGIN}/Account/Login?ReturnUrl=${encodeURIComponent(returnUrl)}`;
  const html = { name: "Content-Type", value: "text/html; charset=utf-8" };

  const page = {
    request: { url: loginUrl, method: "GET", headers: [{ name: "Sec-Fetch-Dest", value: "document" }] },
    response: { status: 200, headers: [html] }
  };
  assert.ok(shouldCapture(page), "login page");
  assert.ok(shouldCapture({ ...page, request: { ...page.request, headers: [] }, _resourceType: "document" }), "document by resource type");
  assert.ok(!shouldCapture({ ...page, request: { ...page.request, headers: [] } }), "HTML fragment");
  assert.ok(shouldCapture({ ...page, request: { ...page.request, headers: [] }, response: { status: 302, headers: [html] } }), "redirect");

  const endpoints = capture([
    { url: loginUrl, responseText: "<html>login</html>", responseHeaders: [html] },
    {
      method: "post", url: loginUrl, status: 302, contentType: "application/x-www-form-urlencoded",
      request: `Username=jan&Password=geheim&ReturnUrl=${encodeURIComponent(returnUrl)}`,
      responseHeaders: [{ name: "Location", value: returnUrl }]
    },
    {
      url: `${LOGIN}${returnUrl}`, status: 302,
      responseHeaders: [{ name: "Location", value: "https://app.example.test/callback.html?code=SECRETCODE&state=xyz" }]
    }
  ]);

  const rules = emptyRules();
  setKeyRule(rules, "client_id", "keep");
  setKeyRule(rules, "scope", "keep");
  const doc = buildMaskedExamples(endpoints, { rules });
  const text = JSON.stringify(doc);
  for (const secret of ["geheim", "SECRETCODE", "abc123", "jan", "xyz"]) assert.ok(!text.includes(secret), `leaked ${secret}`);

  const expandedReturnUrl = {
    url: "/connect/authorize/callback",
    query: { client_id: "eu.app", redirect_uri: "https://app.example.test/callback.html", scope: "openid api", code_challenge: "<str:6>" }
  };
  const [loginPage, loginPost] = doc.examples.filter(f => f.path === "/Account/Login");
  assert.deepEqual(asJson(loginPage.query), { ReturnUrl: expandedReturnUrl });
  assert.equal(loginPage.responseContentType, "text/html; charset=utf-8");
  assert.equal(loginPage.responseBody, "<str:18>");

  assert.deepEqual(asJson(loginPost.requestForm), { Username: "<str:3:username>", Password: "<secret>", ReturnUrl: expandedReturnUrl });
  assert.equal(loginPost.redirect.url, `${LOGIN}/connect/authorize/callback`);
  assert.equal(loginPost.redirect.query.client_id, "eu.app");

  const callback = doc.examples.find(f => f.path === "/connect/authorize/callback");
  assert.deepEqual(asJson(callback.redirect), {
    url: "https://app.example.test/callback.html",
    query: { code: "<str:10>", state: "<str:3>" }
  });

  const original = buildOriginals(endpoints).examples.find(o => o.path === "/connect/authorize/callback");
  assert.equal(original.redirect, "https://app.example.test/callback.html?code=SECRETCODE&state=xyz");
});

test("value search finds a value in responses, forms and queries, and its matches mark every one", () => {
  const endpoints = capture([
    { url: `${API}/api/users/1`, response: { email: "jan@sample.example", contacts: [{ email: "other@x.example" }, { email: "JAN@sample.example" }] } },
    { url: `${API}/api/users/2`, response: { "jan@sample.example": { role: "parent" } } },
    { method: "post", url: `${API}/login?hint=jan%40sample.example`, request: "user=jan@sample.example&pw=x", contentType: "application/x-www-form-urlencoded", response: {} }
  ]);

  const matches = findValueMatches(endpoints, "JAN@sample");
  const found = matches.map(m => `${m.endpointKey} ${m.where} ${m.path} ${m.key} ×${m.count}`).sort();
  assert.deepEqual(found, [
    "get /api/users/{userId} response contacts[].email email ×1",
    "get /api/users/{userId} response email email ×1",
    "post /login query hint hint ×1",
    "post /login request user user ×1"
  ]);
  assert.deepEqual(findValueMatches(endpoints, "ja"), [], "too short");

  const rules = emptyRules();
  for (const m of matches) setFieldRule(rules, m.where, m.endpointKey, m.path, "email");
  const doc = buildMaskedExamples(endpoints, { rules });
  const text = JSON.stringify(doc);
  assert.ok(!text.includes("sample.example"));
  const login = doc.examples.find(f => f.path === "/login");
  assert.equal(login.query.hint, "<email>");
  assert.equal(login.requestForm.user, "<email>");
});

test("compact arrays remove repeated structures and retain late and nested variants", () => {
  const values = Array.from({ length: 1000 }, (_, id) => ({
    id, items: [{ code: 1 }, { code: 2 }], label: "same"
  }));
  // Same structure, but different key order, values, text length and array count.
  values.push({ label: "different length", items: [{ code: 3 }], id: 1001 });
  values.push({ id: 1002, items: [], label: "same", optional: null });
  const endpoints = capture([{ method: "post", url: `${API}/bulk`, request: { values }, response: { values } }]);
  const ordinary = buildMaskedExamples(endpoints, { linkIds: false });
  assert.equal(ordinary.arrayMode, "first-3-items");
  assert.equal(ordinary.examples[0].responseBody.values.length, 3);

  const compact = buildMaskedExamples(endpoints, { compactArrays: true, linkIds: false });
  assert.equal(compact.arrayMode, "unique-structures");
  const expected = [
    { id: "<int>", items: [{ code: "<int>" }], label: "<str:4>" },
    { id: "<int>", items: [], label: "<str:4>", optional: null }
  ];
  assert.deepEqual(asJson(compact.examples[0].responseBody.values), expected);
  assert.deepEqual(asJson(compact.examples[0].requestBody.values), expected);
  assert.deepEqual(buildOriginals(endpoints).examples[0].responseBody, { values });
  assert.deepEqual(buildOriginals(endpoints).examples[0].requestBody, { values });
  assert.ok(!JSON.stringify(compact).includes('"same"'));
});

test("compact root arrays preserve empty arrays and JSON types, ignoring values and list order", () => {
  const input = [null, null, "", "", 1, 2, 1.5, 2.5, true, false, "ab", "cd", "long", [], [], [1, 2], [1], [1, "x"], ["x", 1]];
  const endpoints = capture([{ url: `${API}/list`, response: input }]);
  const doc = buildMaskedExamples(endpoints, { compactArrays: true });
  assert.deepEqual(asJson(doc.examples[0].responseBody), [
    null, "", "<int>", "<float>", "<bool>", [], ["<int>"], ["<int>", "<str:1>"]
  ]);
  const empty = capture([{ url: `${API}/empty`, response: [] }]);
  assert.deepEqual(buildMaskedExamples(empty, { compactArrays: true }).examples[0].responseBody, []);
});

test("compact arrays mask the representative with categories and keep rules and handle unsafe keys", () => {
  const rules = emptyRules();
  setKeyRule(rules, "status", "keep");
  setKeyRule(rules, "email", "email");
  const first = JSON.parse('{"__proto__":"aa","status":"OPEN","email":"a@b.test"}');
  const second = JSON.parse('{"email":"c@d.test","status":"OPEN","__proto__":"bb"}');
  const third = { ...first, status: "CLOSED" };
  const endpoints = capture([{ url: `${API}/list`, response: [first, second, third] }]);
  const result = buildMaskedExamples(endpoints, { rules, compactArrays: true }).examples[0].responseBody;
  assert.deepEqual(asJson(result), [
    JSON.parse('{"__proto__":"<str:2>","status":"OPEN","email":"<email>"}')
  ]);
});

test("standard string formats get their own marker; lookalikes and free text stay <str:N>", () => {
  const formats = {
    "jan@sample.example": "<email>", "first.last+tag@sub.sample.example": "<email>",
    "192.168.1.255": "<ipv4>", "0.0.0.0": "<ipv4>",
    "2001:db8::ff00:42:8329": "<ipv6>", "::1": "<ipv6>", "fe80::1%eth0": "<ipv6>", "::ffff:192.0.2.128": "<ipv6>",
    "1:2:3:4:5:6:7:8": "<ipv6>",
    "2026-05-01": "<date>", "2026-05-01T10:15:30Z": "<datetime>", "2026-05-01T10:15:30.123+02:00": "<datetime>",
    "2026-05-01 10:15": "<datetime>", "2026-05-01T23:59:60Z": "<datetime>",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl": "<jwt>", "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.": "<jwt>",
    "SGVsbG8gd29ybGQsIHRoaXMgaXMgYmFzZTY0": "<base64:36>", "QUJDREVGR0hJSktMTU5PUA==": "<base64:24>",
    "dGhpcyBpcyBhIGxvbmdlciBiYXNlNjR1cmwgdmFsdWU_": "<base64url:44>"
  };
  for (const [text, marker] of Object.entries(formats)) assert.equal(typeMarker(text), marker, text);

  const lookalikes = [
    "mailto:jan@sample.example", "jan@sample", "@sample.example", "a b@sample.example",
    "256.1.1.1", "1.2.3", "01.2.3.4", "12:30", "10:00:00", "aa:bb:cc:dd:ee:ff", ":::", "1::2::3", "1:2:3:4:5:6:7:8:9", "g::1",
    "2026-13-01", "2026-02-32", "2026-05-01T24:00:00Z", "2026-05-01T10:15:30+25:00", "20260501",
    "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0", "abc.def.ghi",
    "thisisalongplainword", "foo/bar/baz/quxs", "d41d8cd98f00b204e9800998ecf8427e", "SGVsbG8gd29ybGQ", "plain text with spaces", "short=="
  ];
  for (const text of lookalikes) assert.equal(typeMarker(text), `<str:${[...text].length}>`, text);

  // A category that only repeats the format is left out; others follow; links come before the category
  assert.equal(typeMarker("jan@sample.example", "email"), "<email>");
  assert.equal(typeMarker("jan@sample.example", "name"), "<email:name>");
  assert.equal(typeMarker("2026-05-01", "date"), "<date>");
  assert.equal(typeMarker("2026-05-01", "birthdate"), "<date:birthdate>");
  assert.equal(typeMarker("192.168.1.1", "address", 3), "<ipv4#3:address>");
  assert.equal(typeMarker("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "secret"), "<secret>");
  assert.equal(typeMarker("jan@sample.example", "keep"), "jan@sample.example");
});

test("UUIDs get a <uuid> marker, with the category appended; other 36-character text stays <str:36>", () => {
  const id = "6F9619FF-8b86-d011-B42D-00c04fc964ff";
  assert.equal(typeMarker(id), "<uuid>");
  assert.equal(typeMarker(id.toLowerCase(), "id"), "<uuid:id>");
  assert.equal(typeMarker(id, "secret"), "<secret>");
  assert.equal(typeMarker(id, "keep"), id);
  for (const notUuid of ["6f9619ff8b86d011b42d00c04fc964ff", "6f9619ff-8b86-d011-b42d-00c04fc964fg", "x6f9619ff-8b86-d011-b42d-00c04fc964ff", "6f9619ff-8b86-d011-b42d-00c04fc964ff "]) {
    assert.equal(typeMarker(notUuid), `<str:${notUuid.length}>`, notUuid);
  }
  const endpoints = capture([{ url: `${API}/o`, response: { id, nested: [id], note: `id ${id}` } }]);
  assert.deepEqual(asJson(buildMaskedExamples(endpoints, { linkIds: false }).examples[0].responseBody), { id: "<uuid>", nested: ["<uuid>"], note: "<str:39>" });
});

test("equal identifiers share a number across bodies, queries, forms and URLs; other values stay unlinked", () => {
  const rules = emptyRules();
  setKeyRule(rules, "ref", "id");
  const u1 = "6f9619ff-8b86-d011-b42d-00c04fc964ff";
  const u2 = "7a9619ff-8b86-d011-b42d-00c04fc964aa";
  const endpoints = capture([
    {
      url: `${API}/users/4242424/files/${u1.toUpperCase()}?userId=4242424&page=4242424&ref=abc`,
      response: { id: 4242424, ownerId: "4242424", owner_uuid: u1, other: u2, age: 4242424, count: 7, ref: "abc", refs: ["abc"], ratio: 1.5, name: "n", password: "p" },
      request: undefined
    },
    { method: "post", url: `${API}/posts`, contentType: "application/x-www-form-urlencoded", request: `userId=7&link=${encodeURIComponent(`https://cdn.example.test/u/${u2}/x`)}`, response: { id: 7, parentId: null, emptyId: "" } }
  ]);
  const doc = buildMaskedExamples(endpoints, { rules });
  const [posts, user] = [doc.examples.find(e => e.path === "/posts"), doc.examples.find(e => e.path.startsWith("/users"))];
  assert.equal(user.url, `${API}/users/<int#1>/files/<uuid#2>`);
  assert.deepEqual(asJson(user.query), { userId: "<int#1>", page: "<int>", ref: "<str:3#3:id>" });
  assert.deepEqual(asJson(user.responseBody), {
    id: "<int#1>", ownerId: "<str:7#1>", owner_uuid: "<uuid#2>", other: "<uuid#4>", age: "<int>", count: "<int>",
    ref: "<str:3#3:id>", refs: ["<str:3>"], ratio: "<float>", name: "<str:1>", password: "<secret>"
  });
  assert.deepEqual(asJson(posts.requestForm), { userId: "<int#5>", link: "https://cdn.example.test/u/<uuid#4>/x" });
  assert.deepEqual(asJson(posts.responseBody), { id: "<int#5>", parentId: null, emptyId: "" });
  assert.match(JSON.stringify(doc.note), /#n after the type/);

  const off = buildMaskedExamples(endpoints, { rules, linkIds: false });
  assert.ok(!JSON.stringify(off).includes("#"), "no link numbers when switched off");
  assert.ok(!off.note.includes("#n"));
  assert.equal(buildMaskedExamples(endpoints, { rules }).examples[0].path, doc.examples[0].path, "numbering is deterministic");
  assert.deepEqual(buildMaskedExamples(endpoints, { rules }), doc);
  assert.ok(!/4242424|6f9619ff|7a9619ff/i.test(JSON.stringify(doc)));
});

test("identifier field names are recognised by their notation, not by a trailing 'id'", async () => {
  const { isIdentifierKey } = await import("../lib/security-filters.js");
  for (const key of ["id", "ID", "Id", "userId", "user_id", "user-id", "userID", "uuid", "orderUuid", "guid"]) assert.ok(isIdentifierKey(key), key);
  for (const key of ["valid", "paid", "android", "width", "identifier", "idea", "bid", "grid", "", "Idle"]) assert.ok(!isIdentifierKey(key), key);
});

test("small integers under code-like keys stay readable in masked examples; other numbers stay masked", () => {
  const response = {
    roleType: 3, status: -1, listType: 0, connectionRoleType: 12, type: 9999, nested: { filterType: 2 },
    items: [{ status: 1 }, { status: 2 }], statuses: [1],
    level: 1700000000, kind: 10000, category: 2.5, count: 7, typeName: 4, age: 9, state: "OPEN", role: "ADMIN"
  };
  const endpoints = capture([{ url: `${API}/records?type=2&status=10000&count=7&limit=3&kind=007&category=-1`, response }]);
  const example = buildMaskedExamples(endpoints).examples[0];
  assert.deepEqual(asJson(example.responseBody), {
    roleType: 3, status: -1, listType: 0, connectionRoleType: 12, type: 9999, nested: { filterType: 2 },
    items: [{ status: 1 }, { status: 2 }], statuses: ["<int>"],
    level: "<int>", kind: "<int>", category: "<float>", count: "<int>", typeName: "<int>", age: "<int>",
    state: "<str:4>", role: "<str:5>"
  });
  assert.deepEqual(asJson(example.query), { type: "2", status: "<int>", count: "<int>", limit: "<int>", kind: "<int>", category: "-1" },
    "query values follow the same rule, and only when the text is that whole number");
});

test("a mark on a code-like key still wins over its readable integers", () => {
  const endpoints = capture([{ url: `${API}/records`, response: { roleType: 3, status: 2, type: 1 } }]);
  const rules = emptyRules();
  setKeyRule(rules, "roleType", "text");
  setKeyRule(rules, "status", "keep");
  setFieldRule(rules, "response", "get /records", "type", "secret");
  assert.deepEqual(asJson(buildMaskedExamples(endpoints, { rules }).examples[0].responseBody),
    { roleType: "<int:text>", status: 2, type: "<secret>" });
});

test("only a small whole number is a code: a large one never becomes an enum in the API description", () => {
  const endpoints = capture([{ url: `${API}/records`, response: { roleType: 3, status: 1700000000, level: 10000, kind: 9999, name: "Jan" } }]);
  const spec = generateSpec({ endpoints, servers: { [API]: 1 }, securitySchemes: {} });
  const props = spec.paths["/records"].get.responses["200"].content["application/json"].schema.properties;
  assert.deepEqual(props.roleType.enum, [3]);
  assert.deepEqual(props.kind.enum, [9999]);
  assert.equal(props.status.enum, undefined, "a timestamp under 'status' is not a code");
  assert.equal(props.level.enum, undefined);
  assert.equal(props.name.enum, undefined);
});

test("type markers count characters, not UTF-16 units", () => {
  assert.equal(typeMarker("😀ab"), "<str:3>");
  assert.equal(typeMarker(12, "id"), "<int:id>");
  assert.equal(typeMarker("x", "secret"), "<secret>");
});
