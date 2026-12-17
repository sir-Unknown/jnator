import { test } from "node:test";
import assert from "node:assert/strict";
import { graphqlOperation } from "../lib/graphql.js";

const body = (payload) => JSON.stringify(payload);

test("the operation is named by operationName, then by the document, then by what it selects", () => {
  assert.deepEqual(graphqlOperation(body({ operationName: "GetPupils", query: "query GetPupils { pupils { id } }" })),
    { name: "GetPupils", type: "query" });
  assert.deepEqual(graphqlOperation(body({ operationName: null, query: "mutation CancelLesson($id: ID!) { cancel(id: $id) { ok } }" })),
    { name: "CancelLesson", type: "mutation" }, "declared in the document when the client sends no name");
  assert.deepEqual(graphqlOperation(body({ query: "{ pupils { id } }" })), { name: "pupils", type: "query" });
  assert.deepEqual(graphqlOperation(body({ query: "mutation { renamed: updateName(name: \"x\") { ok } }" })),
    { name: "updateName", type: "mutation" }, "an alias is not the field");
  assert.deepEqual(graphqlOperation(body({ query: "subscription { messageAdded { id } }" })), { name: "messageAdded", type: "subscription" });
});

test("operationName picks the operation of a document that holds several", () => {
  const query = "query First { a } mutation Second { b }";
  assert.deepEqual(graphqlOperation(body({ operationName: "Second", query })), { name: "Second", type: "mutation" });
  assert.deepEqual(graphqlOperation(body({ operationName: "First", query })), { name: "First", type: "query" });
});

test("comments do not name the operation and a name that is no identifier is not used", () => {
  assert.equal(graphqlOperation(body({ query: "# query Hidden\n{ pupils { id } }" })).name, "pupils");
  assert.equal(graphqlOperation(body({ operationName: "a-b c", query: "{ pupils { id } }" })).name, "pupils");
});

test("anything that is not a GraphQL request is left alone", () => {
  for (const text of [
    body({ query: "hello world" }), // a search box
    body({ query: "query foo" }), // words, no selection set
    body({ q: "{ a }" }),
    body([{ query: "{ a }" }, { query: "{ b }" }]), // batches are not split
    body("{ a }"),
    "not json", "", null, undefined
  ]) assert.equal(graphqlOperation(text), null, String(text));
});
