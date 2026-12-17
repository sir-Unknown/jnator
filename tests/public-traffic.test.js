import { test } from "node:test";
import assert from "node:assert/strict";
import { publicDomainKind, isPublicSnapshot, isPublicEndpoint } from "../lib/public-traffic.js";

const get = (url, extra = {}) => ({ url, method: "GET", headers: [], responseHeaders: [], ...extra });

test("well-known public infrastructure is recognised by what it is, subdomains included", () => {
  assert.equal(publicDomainKind("https://fonts.googleapis.com"), "fonts and CDNs");
  assert.equal(publicDomainKind("https://use.typekit.net"), "fonts and CDNs");
  assert.equal(publicDomainKind("https://www.gstatic.com"), "fonts and CDNs");
  assert.equal(publicDomainKind("https://o123.ingest.sentry.io"), "analytics and monitoring");
  assert.equal(publicDomainKind("https://static.zdassets.com"), "support and chat widgets");
  assert.equal(publicDomainKind("https://example.zendesk.com"), "support and chat widgets");
  assert.equal(publicDomainKind("challenges.cloudflare.com"), "security checks", "a bare host works too");
  assert.equal(publicDomainKind("HTTPS://FONTS.GOOGLEAPIS.COM:443"), "fonts and CDNs", "case and port do not matter");
});

test("Pusher's telemetry is public, an app's own Pusher traffic is not", () => {
  assert.equal(publicDomainKind("https://stats.pusher.com"), "analytics and monitoring");
  for (const server of ["https://pusher.com", "https://ws-eu.pusher.com", "https://sockjs.pusher.com", "https://app.pusher.example.test",
    "https://stats.pusher.com.evil.example"]) {
    assert.equal(publicDomainKind(server), null, server);
  }
});

test("everything else stays visible, also look-alikes and a school's own site", () => {
  for (const server of ["https://api.example.test", "https://school.example", "https://notgstatic.com", "https://gstatic.com.evil.example",
    "https://sentry.io.example.test", "https://googleapis.com", "https://www.google.com", "", "not a url", "https://"]) {
    assert.equal(publicDomainKind(server), null, server);
  }
});

test("preflights are public whatever they ask", () => {
  assert.equal(isPublicSnapshot({ url: "https://api.example.test/v1/users", method: "OPTIONS" }), true);
  assert.equal(isPublicSnapshot({ url: "https://api.example.test/v1/users", method: "options", headers: [{ name: "Authorization", value: "x" }] }), true);
});

test("static files, icons, manifests and well-known documents are public without credentials", () => {
  for (const url of ["https://a.example/app.js", "https://a.example/s/theme.CSS", "https://a.example/f/x.woff2?v=3", "https://a.example/logo.png",
    "https://a.example/img/a.SVG", "https://a.example/favicon.ico", "https://a.example/manifest.json", "https://a.example/.well-known/openid-configuration",
    "https://a.example/robots.txt", "https://a.example/app.js.map"]) {
    assert.equal(isPublicSnapshot(get(url)), true, url);
  }
  assert.equal(isPublicSnapshot(get("https://a.example/blob/123", { responseHeaders: [{ name: "Content-Type", value: "font/woff2" }] })), true, "by content type");
  assert.equal(isPublicSnapshot(get("https://a.example/blob/123", { responseHeaders: [{ name: "content-type", value: "application/javascript; charset=utf-8" }] })), true);
  assert.equal(isPublicSnapshot(get("https://a.example/blob/123", { method: "HEAD", responseHeaders: [{ name: "content-type", value: "image/png" }] })), true);
});

test("an API call, a page, a write, a credential or a signed link is not public", () => {
  assert.equal(isPublicSnapshot(get("https://a.example/api/v1/users", { responseHeaders: [{ name: "Content-Type", value: "application/json" }] })), false);
  assert.equal(isPublicSnapshot(get("https://a.example/Account/Login", { responseHeaders: [{ name: "Content-Type", value: "text/html" }] })), false);
  assert.equal(isPublicSnapshot(get("https://a.example/app.js", { method: "POST" })), false, "a write is never public");
  assert.equal(isPublicSnapshot(get("https://a.example/logo.png", { headers: [{ name: "Authorization", value: "Bearer x" }] })), false, "a file behind a login");
  assert.equal(isPublicSnapshot(get("https://a.example/logo.png", { headers: [{ name: "X-Api-Key", value: "k" }] })), false);
  for (const query of ["Signature=abc", "expires=1", "Key-Pair-Id=K1", "token=t", "X-Amz-Signature=s", "access_token=a"]) {
    assert.equal(isPublicSnapshot(get(`https://a.example/avatars/a.jpg?${query}`)), false, `signed link: ${query}`);
  }
  assert.equal(isPublicSnapshot({ url: "not a url", method: "GET" }), false);
  assert.equal(isPublicSnapshot({ url: "https://a.example/app.js" }), false, "no method: not known to be a read");
});

test("an endpoint is public only when every request it was seen with is", () => {
  const css = get("https://a.example/app.css");
  const json = get("https://a.example/api", { responseHeaders: [{ name: "Content-Type", value: "application/json" }] });
  assert.equal(isPublicEndpoint({ snapshots: [css, css] }), true);
  assert.equal(isPublicEndpoint({ snapshots: [css, json] }), false);
  assert.equal(isPublicEndpoint({ snapshots: [] }), false);
  assert.equal(isPublicEndpoint({}), false);
});
