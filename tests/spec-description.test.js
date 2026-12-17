import { test } from "node:test";
import assert from "node:assert/strict";
import { generateSpec } from "../lib/openapi-generator.js";
import { parseFormFields } from "../lib/form-params.js";
import { describedResponseMedia, plainMediaSchema } from "../lib/media-types.js";
import { shouldCapture } from "../lib/security-filters.js";

const endpoint = (overrides) => ({
  method: "post", path: "/x", pathParams: [], queryParams: [], requestSchema: null, responses: {}, authScheme: null, ...overrides
});
const specOf = (...endpoints) => generateSpec({
  endpoints: new Map(endpoints.map(e => [`${e.method} ${e.path}`, e])), servers: {}, securitySchemes: {}
});

test("each GraphQL operation is its own path, with its own name and a unique operationId", () => {
  const spec = specOf(
    endpoint({ path: "/graphql#GetPupils", operation: { name: "GetPupils", type: "query" } }),
    endpoint({ path: "/graphql#CancelLesson", operation: { name: "CancelLesson", type: "mutation" } }),
    endpoint({ path: "/graphql" })
  );
  assert.deepEqual(Object.keys(spec.paths), ["/graphql#GetPupils", "/graphql#CancelLesson", "/graphql"]);
  const ops = Object.values(spec.paths).map(p => p.post);
  assert.deepEqual(ops.map(o => o.operationId), ["postGraphqlGetPupils", "postGraphqlCancelLesson", "postGraphql"]);
  assert.equal(new Set(ops.map(o => o.operationId)).size, 3);
  assert.equal(ops[0].summary, "GraphQL query GetPupils");
  assert.deepEqual(ops[1]["x-graphql-operation"], { name: "CancelLesson", type: "mutation" });
  assert.deepEqual(ops.map(o => o.tags), [["graphql"], ["graphql"], ["graphql"]], "the fragment never reaches the tag");
  assert.equal(ops[2]["x-graphql-operation"], undefined, "a plain endpoint stays plain");
});

test("a form body is described as a form, with the field names and no values", () => {
  const fields = parseFormFields("socket_id=123.456&channel_name=private-chat&tag=a&tag=b&return=%2Fa%3Fx%3D1");
  assert.deepEqual({ ...fields }, { socket_id: "123.456", channel_name: "private-chat", tag: ["a", "b"], return: "/a?x=1" });
  const spec = specOf(endpoint({
    path: "/pusher/auth", requestMediaType: "application/x-www-form-urlencoded",
    requestSchema: { type: "object", properties: { socket_id: { type: "string" } } }
  }));
  const content = spec.paths["/pusher/auth"].post.requestBody.content;
  assert.deepEqual(Object.keys(content), ["application/x-www-form-urlencoded"]);
  assert.ok(!JSON.stringify(spec).includes("123.456"));
});

test("a body without a schema is still described by its media type", () => {
  const spec = specOf(endpoint({
    method: "get", path: "/home",
    responses: {
      200: { schema: null, count: 2, mediaType: "text/html" },
      201: { schema: null, count: 1, mediaType: "image/png" },
      204: { schema: null, count: 1, mediaType: null },
      202: { schema: { type: "object" }, count: 1, mediaType: "text/plain" }
    }
  }));
  const r = spec.paths["/home"].get.responses;
  assert.deepEqual(r[200].content, { "text/html": { schema: { type: "string" } } });
  assert.deepEqual(r[201].content, { "image/png": { schema: { type: "string", format: "binary" } } });
  assert.equal(r[204].content, undefined);
  assert.deepEqual(Object.keys(r[202].content), ["application/json", "text/plain"]);
});

test("only a body that is neither JSON, empty nor a redirect is described by its media type", () => {
  assert.equal(describedResponseMedia("text/html; charset=utf-8", 200), "text/html");
  assert.equal(describedResponseMedia("Application/PDF", 200), "application/pdf");
  for (const [type, status] of [["application/json", 200], ["application/problem+json", 400], ["", 200],
    ["x-unknown", 200], [undefined, 200], ["text/html", 302]]) {
    assert.equal(describedResponseMedia(type, status), null, `${type} ${status}`);
  }
  assert.deepEqual(plainMediaSchema("application/xml"), { type: "string" });
  assert.deepEqual(plainMediaSchema("application/octet-stream"), { type: "string", format: "binary" });
});

test("a request that never got an answer is not captured, so no response 0 is described", () => {
  const entry = (status) => ({ request: { url: "https://app.example.test/x", headers: [] }, response: { status, headers: [] } });
  assert.equal(shouldCapture(entry(0)), false);
  assert.equal(shouldCapture({ request: entry(0).request }), false);
  assert.equal(shouldCapture(entry(200)), true);
});
