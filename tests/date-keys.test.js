import { test } from "node:test";
import assert from "node:assert/strict";
import { collectDateFields, dateShape } from "../lib/date-keys.js";
import { suggestCategory, isBirthKey } from "../lib/key-hints.js";
import { emptyRules, setKeyRule } from "../lib/sensitive-categories.js";

const snapshot = (body, url = "https://api.example.test/records") =>
  ({ url, headers: [], responseBody: JSON.stringify(body) });
const endpoints = (...list) => new Map(list.map(([key, ...snapshots]) => [key, { snapshots }]));

test("every part of a date of birth is recognised, a place of birth is not", () => {
  for (const key of ["birthDate", "birthday", "birth_month", "BirthYear", "date_of_birth", "yearOfBirth",
    "monthOfBirth", "dob", "DOB", "birth", "born", "geboortedatum", "geboortejaar", "birth-time"]) {
    assert.equal(isBirthKey(key), true, key);
  }
  for (const key of ["placeOfBirth", "birthPlace", "country_of_birth", "cityOfBirth"]) {
    assert.equal(isBirthKey(key), false, key);
    assert.equal(suggestCategory(key), "address", `${key} is a location`);
  }
  for (const key of ["createdAt", "updatedAt", "date", "startDate", "expires", "birthName", "dobby", "bornagain", "birthRate"]) {
    assert.equal(isBirthKey(key), false, key);
  }
});

test("dates are recognised by shape; numbers, ids and plain text are not", () => {
  assert.equal(dateShape("1990-05-17"), "date");
  assert.equal(dateShape("2024-11-05T10:30:00Z"), "date-time");
  assert.equal(dateShape("2024-11-05 10:30"), "date-time");
  assert.equal(dateShape("17-05-1990"), "date (other format)");
  assert.equal(dateShape("05/17/1990"), "date (other format)");
  assert.equal(dateShape("1990/05/17"), "date (other format)");
  for (const value of ["", "1990", "19900517", "1990-13-45", "text", "12:30", "v1.2.3", 1700000000, true, null]) {
    assert.equal(dateShape(value), null, String(value));
  }
});

test("date fields are listed once per name, birth-related first, then A to Z", () => {
  const list = collectDateFields(endpoints(
    ["get /a", snapshot({ zeta: "2024-01-01", Alpha: "2024-02-02", birthYear: 1990, name: "Jan", count: 3, id: "5" })],
    ["get /b", snapshot({ people: [{ dateOfBirth: "1990-05-17", alpha: "2024-03-03" }, { dateOfBirth: "1991-06-18" }], beta: "05-11-2024" })]
  ), emptyRules()).fields;
  assert.deepEqual(list.map(field => field.key), ["birthYear", "dateOfBirth", "Alpha", "alpha", "beta", "zeta"]);
  assert.deepEqual(list.map(field => field.birth), [true, true, false, false, false, false]);
  const dob = list.find(field => field.key === "dateOfBirth");
  assert.deepEqual([dob.count, dob.endpoints, dob.formats, dob.examples], [2, 1, [["date", 2]], ["1990-05-17", "1991-06-18"]]);
  assert.deepEqual(list.find(field => field.key === "birthYear").formats, [["number", 1]], "a birth field is listed whatever its values look like");
  assert.ok(!list.some(field => ["name", "count", "id"].includes(field.key)));
});

test("dates in requests, forms and queries count, with formats, endpoints and a few examples", () => {
  const post = {
    url: "https://api.example.test/records?since=2024-01-01&until=2024-02-01T00:00:00Z",
    headers: [{ name: "Content-Type", value: "application/x-www-form-urlencoded" }],
    body: "birth_day=17&applied=2024-03-03", responseBody: JSON.stringify({ applied: "2024-03-03", appliedAt: "2024-03-03T08:00:00Z" })
  };
  const list = collectDateFields(endpoints(["post /x", post, snapshot({ applied: "2024-04-04" })], ["get /y", snapshot({ applied: "2024-05-05", more: ["2024-06-06", "2024-06-07", "2024-06-08", "2024-06-09"] })]), emptyRules()).fields;
  const by = key => list.find(field => field.key === key);
  assert.deepEqual(list.map(field => field.key), ["birth_day", "applied", "appliedAt", "more", "since", "until"]);
  assert.deepEqual([by("applied").count, by("applied").endpoints], [4, 2]);
  assert.deepEqual(by("applied").examples, ["2024-03-03", "2024-04-04", "2024-05-05"], "three different examples, first seen first");
  assert.deepEqual(by("more").examples.length, 3);
  assert.equal(by("more").count, 4, "list items count one by one");
  assert.deepEqual(by("appliedAt").formats, [["date-time", 1]]);
  assert.equal(by("birth_day").formats[0][0], "text", "a form value is text");
});

test("a field that is not always a date is listed with its dates only", () => {
  const list = collectDateFields(endpoints(["get /a", snapshot({ when: "2024-01-01" }), snapshot({ when: "soon" }), snapshot({ when: 7 })]), emptyRules()).fields;
  assert.deepEqual(list.map(field => [field.key, field.count, field.formats]), [["when", 1, [["date", 1]]]]);
  assert.equal(collectDateFields(endpoints(["get /a", snapshot({ when: "soon", n: 3 })]), emptyRules()).fields.length, 0);
});

test("secrets by name, data keys and nameless values are not reviewed as date fields", () => {
  const list = collectDateFields(endpoints(["get /a", snapshot({
    auth: { issued: "2024-01-01" }, password: "2024-01-01", token: ["2024-01-01"],
    "2024-02-02": { visible: "2024-03-03" }, days: { "2024-04-04": 5 }
  }), snapshot("2024-05-05"), snapshot(["2024-06-06"]), snapshot({ list: [["2024-07-07"]] })]), emptyRules()).fields;
  assert.deepEqual(list.map(field => field.key), ["list", "visible"], "an array under a name belongs to that name");
});

test("a date of birth counts as decided without a mark, and a decision of the user replaces it", () => {
  const all = endpoints(["get /a", snapshot({ birthDate: "1990-05-17", dob: "17-05-1990", createdAt: "2024-01-01" })]);
  const decisions = (rules) => Object.fromEntries(collectDateFields(all, rules).fields.map(f => [f.key, f.decision]));
  assert.deepEqual(decisions(emptyRules()), { birthDate: "birthdate", dob: "birthdate", createdAt: undefined });
  const rules = emptyRules();
  setKeyRule(rules, "dob", "keep");
  setKeyRule(rules, "birthDate", "text");
  assert.deepEqual(decisions(rules), { birthDate: "text", dob: "keep", createdAt: undefined });
});

test("the decision of each field name is its key mark; scope can be one endpoint", () => {
  const rules = emptyRules();
  setKeyRule(rules, "birthDate", "birthdate");
  setKeyRule(rules, "createdAt", "keep");
  setKeyRule(rules, "email", "email");
  const all = endpoints(["get /a", snapshot({ birthDate: "1990-05-17", createdAt: "2024-01-01", email: "a@example.test", updatedAt: "2024-02-02" })],
    ["get /b", snapshot({ onlyHere: "2024-03-03" })]);
  const fields = collectDateFields(all, rules).fields;
  assert.deepEqual(fields.map(field => [field.key, field.decision]), [
    ["birthDate", "birthdate"], ["createdAt", "keep"], ["onlyHere", undefined], ["updatedAt", undefined]
  ]);
  assert.deepEqual(collectDateFields(all, rules, { endpointKey: "get /b" }).fields.map(field => field.key), ["onlyHere"]);
  assert.deepEqual(collectDateFields(all, rules, { endpointKey: "get /missing" }).fields, []);
  assert.deepEqual(collectDateFields(new Map(), rules).fields, []);
});
