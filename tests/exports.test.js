/**
 * Privacy guarantees of the exports: no observed value reaches the OpenAPI
 * document or the fixtures, except what a user marks "keep".
 *
 * Run with `node --test` (no dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { normalizePath, parseQueryParams, extractBaseUrl } from "../lib/normalizer.js";
import { inferSchema, mergeSchemas } from "../lib/schema-inference.js";
import { generateSpec } from "../lib/openapi-generator.js";
import { buildFixtures, buildOriginals } from "../lib/fixture-anonymizer.js";
import {
  emptyRules, parseRules, mergeRules, setFieldRule, setKeyRule, typeMarker
} from "../lib/sensitive-categories.js";

const API = "https://api.example.test";

/** Endpoint map built the way panel.js processEntry builds it. */
function capture(requests) {
  const endpoints = new Map();
  let timestamp = Date.UTC(2026, 0, 1);

  for (const { method = "get", url, status = 200, response, request, contentType = "application/json" } of requests) {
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
      responseStatus: status, responseBody: response === undefined ? null : JSON.stringify(response),
      timestamp: timestamp += 1000
    });
  }
  return endpoints;
}

const SECRET_VALUES = ["Jan Jansen", "jan@school.example", "De Regenboog", "Schoolreis", "4242424", "987654", "geheim", "0.73", "2026-11-05"];

const user = {
  id: 4242424, displayName: "Jan Jansen", email: "jan@school.example", password: "geheim",
  ratio: 0.73, active: true, avatar: null, nickname: "",
  roles: [{ type: 3, school: { id: 987654, name: "De Regenboog" } }],
  attendance: { "2026-11-05": "present" }
};

function sampleEndpoints() {
  return capture([
    { url: `${API}/api/users/4242424?q=Jan%20Jansen`, response: user },
    { url: `${API}/api/schools/987654/posts`, response: { totalCount: 1, values: [{ id: 1, title: "Schoolreis", body: null }] } },
    { method: "post", url: `${API}/api/posts`, request: { title: "Schoolreis", schoolId: 987654 }, status: 201, response: { id: 5 } },
    { method: "post", url: `${API}/oauth/token`, request: "username=jan&password=geheim", contentType: "application/x-www-form-urlencoded", response: { access_token: "eyJ.a.b", expires_in: 3600 } }
  ]);
}

/** What a consumer gets: the downloaded JSON (fixture objects have no prototype). */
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

test("fixtures replace values by type markers and keep null and empty strings", () => {
  const doc = buildFixtures(sampleEndpoints());
  assertNoSecrets(doc);

  const userFixture = doc.fixtures.find(f => f.path === "/api/users/{userId}");
  assert.equal(userFixture.url, `${API}/api/users/<int>?q=<str:10>`);
  assert.deepEqual(asJson(userFixture.responseBody), {
    id: "<int>", displayName: "<str:10>", email: "<str:18>", password: "<secret>",
    ratio: "<float>", active: "<bool>", avatar: null, nickname: "",
    roles: [{ type: "<int>", school: { id: "<int>", name: "<str:12>" } }],
    attendance: { "<str:10>": "<str:7>" }
  });

  const token = doc.fixtures.find(f => f.path === "/oauth/token");
  assert.deepEqual(asJson(token.requestForm), { username: "<str:3>", password: "<secret>" });
  assert.equal(token.responseBody.access_token, "<secret>");
});

test("marks append the category, keep real values, and apply to request and response bodies", () => {
  const rules = emptyRules();
  setFieldRule(rules, "response", "get /api/users/{userId}", "displayName", "name");
  setFieldRule(rules, "response", "get /api/users/{userId}", "roles[].type", "keep");
  setFieldRule(rules, "request", "post /api/posts", "title", "text");
  setKeyRule(rules, "q", "name");

  const endpoints = sampleEndpoints();
  const doc = buildFixtures(endpoints, { rules });
  const userFixture = doc.fixtures.find(f => f.path === "/api/users/{userId}");
  assert.equal(userFixture.responseBody.displayName, "<str:10:name>");
  assert.equal(userFixture.responseBody.roles[0].type, 3);
  assert.equal(userFixture.url, `${API}/api/users/<int>?q=<str:10:name>`);

  const post = doc.fixtures.find(f => f.path === "/api/posts");
  assert.deepEqual(asJson(post.requestBody), { title: "<str:10:text>", schoolId: "<int>" });

  const spec = generateSpec({ endpoints, servers: { [API]: 4 }, securitySchemes: {}, rules });
  const userSchema = spec.paths["/api/users/{userId}"].get.responses["200"].content["application/json"].schema;
  assert.equal(userSchema.properties.displayName["x-sensitive"], "name");
  const postSchema = spec.paths["/api/posts"].post.requestBody.content["application/json"].schema;
  assert.equal(postSchema.properties.title["x-sensitive"], "text");
});

test("originals match the fixtures one to one and hold the real responses", () => {
  const endpoints = sampleEndpoints();
  const fixtures = buildFixtures(endpoints).fixtures;
  const originals = buildOriginals(endpoints).responses;

  assert.equal(originals.length, fixtures.length);
  originals.forEach((original, i) => {
    assert.equal(original.path, fixtures[i].path);
    assert.equal(original.status, fixtures[i].status);
  });
  assert.deepEqual(originals.find(o => o.path === "/api/users/{userId}").responseBody, user);
});

test("rules from storage or an import drop unknown categories and treat any field name as data", () => {
  const raw = JSON.parse(`{
    "response": { "get /a": { "name": "name", "x": "no-such-category" } },
    "request": { "post /a": { "__proto__": "secret" } },
    "keys": { "constructor": "keep", "y": 42 }
  }`);
  const rules = parseRules(raw);
  // JSON.parse, not an object literal: a literal "__proto__" key would set the prototype
  assert.deepEqual(JSON.parse(JSON.stringify(rules)), JSON.parse(`{
    "response": { "get /a": { "name": "name" } },
    "request": { "post /a": { "__proto__": "secret" } },
    "keys": { "constructor": "keep" }
  }`));
  assert.equal(mergeRules(rules, { keys: { title: "text" } }), 1);
  assert.equal(mergeRules(rules, "not rules"), 0);
});

test("type markers count characters, not UTF-16 units", () => {
  assert.equal(typeMarker("😀ab"), "<str:3>");
  assert.equal(typeMarker(12, "id"), "<int:id>");
  assert.equal(typeMarker("x", "secret"), "<secret>");
});
