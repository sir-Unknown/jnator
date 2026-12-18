import { test } from "node:test";
import assert from "node:assert/strict";
import { suggestCategory, hintRank, hintFor, automaticCategory } from "../lib/key-hints.js";

test("field names suggest a category regardless of case, separators and prefixes", () => {
  const cases = {
    email: ["email", "Email", "e_mail", "workEmail", "emailAddress", "mail", "contact-mail-address"],
    phone: ["phone", "phoneNumber", "mobile_number", "telephone", "Fax", "tel", "msisdn"],
    username: ["username", "user_name", "loginName", "accountName", "screenName", "nickname", "login"],
    birthdate: ["birthDate", "date_of_birth", "dob", "birthday"],
    address: ["address", "street", "postcode", "postalCode", "zip-code", "city", "latitude", "houseNumber"],
    ip: ["ip", "IP", "ipAddress", "ip_address", "IPv4", "ipv6Address", "clientIp", "remote_ip", "X-Forwarded-Ip", "lastIpAddress", "ClientIPAddress"],
    name: ["name", "firstName", "last_name", "displayName", "fullName", "surname", "ownerName", "parent_name", "authorName"],
    organization: ["organization", "companyName", "department", "team", "employer"],
    id: ["id", "userId", "person_id", "customerId", "bsn", "ssn", "nationalId"],
    text: ["title", "message", "comment", "description"]
  };
  for (const [category, keys] of Object.entries(cases)) {
    for (const key of keys) assert.equal(suggestCategory(key), category, `${key} → ${category}`);
  }
});

test("a person's name is certain from the field name, a bare name or another kind of data is not", () => {
  for (const key of ["firstName", "last_name", "middleName", "givenName", "familyName", "surname", "fullName", "displayName",
    "parentName", "ownerName", "Author_Name"]) assert.equal(automaticCategory(key), "name", key);
  for (const key of ["name", "Name", "organizationName", "title", "id", "filename", "login", "handle", "alias"]) {
    assert.equal(automaticCategory(key), null, key);
  }
});

test("username, email, phone, postal address, coordinates, IP address and date of birth are certain from the field name; a city or a location is not", () => {
  const certain = {
    username: ["username", "user_name", "loginName", "accountName", "screenName", "nickname", "userHandle"],
    ip: ["ip", "ipAddress", "ip_address", "clientIp", "remote_ip", "lastIpAddress", "ipv4"],
    email: ["email", "Email", "e_mail", "workEmail", "emailAddress", "mail"],
    phone: ["phone", "phoneNumber", "mobile", "telephone", "fax", "tel"],
    address: ["address", "street", "streetAddress", "houseNumber", "postcode", "postalCode", "zip_code", "homeAddress",
      "latitude", "longitude", "lat", "lng", "lon"],
    birthdate: ["birthDate", "birthday", "birth_month", "birthYear", "dateOfBirth", "dob", "geboortedatum"]
  };
  for (const [category, keys] of Object.entries(certain)) {
    for (const key of keys) assert.equal(automaticCategory(key), category, key);
  }
  for (const key of ["city", "location", "country", "placeOfBirth", "birthPlace", "mac", "organization", "company",
    "url", "title", "status", "created_at", "login", "zip", "ship", "relationship", "recipient", "tip", "grip", "script"]) {
    assert.equal(automaticCategory(key), null, key);
  }
});

test("ordinary technical names are not suggested", () => {
  for (const key of ["fileName", "hostName", "className", "typeName", "status", "count", "createdAt", "valid", "grid", "url", "avatar", "href", "snail", "detail", "role", "page", "size"]) {
    assert.equal(suggestCategory(key), null, key);
  }
});

test("contact data ranks above names, names above ids, ids above free text; no hint has rank 0", () => {
  const order = ["email", "name", "id", "organization", "text"].map(hintRank);
  assert.deepEqual(order, [...order].sort((a, b) => b - a));
  assert.equal(new Set(order).size, order.length);
  assert.ok(hintRank("phone") === hintRank("email") && hintRank("username") === hintRank("email"));
  assert.equal(hintRank(null), 0);
  assert.equal(hintRank("custom-anything"), 0);
  assert.equal(hintRank("keep"), 0);
});

test("the shape of a value fills in when the name says nothing, and never overrides the name", () => {
  assert.equal(hintFor("contact", "email address"), "email");
  assert.equal(hintFor("ref", "UUID"), "id");
  assert.equal(hintFor("ref", "text"), null);
  assert.equal(hintFor("", "email address"), "email");
  assert.equal(hintFor("displayName", "email address"), "name", "the field name wins");
});
