import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizePath } from "../lib/normalizer.js";

const UUID = "9b2f0d1c-0f6e-4c0d-8d2b-5b1e7a3b9c11";

test("a parameter is named after a word before it, never after the raw value of another id", () => {
  assert.equal(normalizePath("/api/v1/inboxes/12/topics/" + UUID + "/messages").normalized,
    "/api/v1/inboxes/{inboxId}/topics/{topicTopicUuid}/messages");
  assert.equal(normalizePath("/users/5/posts/7").normalized, "/users/{userId}/posts/{postId}");
});

test("consecutive ids do not carry their values into the path template", () => {
  const { normalized, params } = normalizePath("/4/2026/11/2168/" + UUID);
  assert.equal(normalized, "/{id}/{id2}/{id3}/{id4}/{uuid}");
  assert.deepEqual(params.map(p => p.name), ["id", "id2", "id3", "id4", "uuid"], "names stay unique");
  assert.ok(!/\d{3}/.test(normalized) && !normalized.includes(UUID), "no value in the template");
  assert.equal(normalizePath("/users/5/5").normalized, "/users/{userId}/{id}");
  assert.equal(normalizePath("/a/1/2/3/4").normalized, "/a/{aId}/{id}/{id2}/{id3}");
  assert.deepEqual(normalizePath("/a/1/2").params.map(p => p.example), ["1", "2"], "the live panel still shows the example");
});

test("ids joined by underscores are one id, in the template and in its name", () => {
  const { normalized, params } = normalizePath("/chats/18395_469526");
  assert.equal(normalized, "/chats/{chatId}");
  assert.equal(params[0].schema.type, "string", "not an integer: it has an underscore");
  assert.equal(normalizePath("/a/12_34_56/b").normalized, "/a/{aId}/b");
  assert.equal(normalizePath("/chats/_469526").normalized, "/chats/_469526", "a leading underscore is a word");
  assert.equal(normalizePath("/v1_2/x").normalized, "/v1_2/x");
});

test("static segments stay as they are, also after an id", () => {
  assert.equal(normalizePath("/users/5/profile/avatar").normalized, "/users/{userId}/profile/avatar");
  assert.equal(normalizePath("/").normalized, "/");
  assert.equal(normalizePath("/af/7d47d7/123456/l").normalized, "/af/7d47d7/{7d47d7Id}/l", "a word that is not an id keeps naming it");
});
