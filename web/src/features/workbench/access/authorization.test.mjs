import { issuer, validAuthorization } from "./authorization.ts";
import assert from "node:assert/strict";
import test from "node:test";

const origin = "http://127.0.0.1:8827";
const query = new URLSearchParams({
  client_id: "omniforge-workbench",
  scope: "openid",
  prompt: "login",
  redirect_uri: origin + "/api/auth/oidc/callback",
  response_type: "code",
  response_mode: "query",
  code_challenge_method: "S256",
  code_challenge: "A".repeat(43),
  nonce: "B".repeat(43),
  state: "C".repeat(43),
});
const url = issuer + "/protocol/openid-connect/auth?" + query;

test("the pinned interactive request returns only to the current Workbench", () => {
  assert.equal(validAuthorization(url, origin), true);
  assert.equal(validAuthorization(url, "http://127.0.0.1:8828"), false);
  assert.equal(validAuthorization(url + "#extra", origin), false);
  assert.equal(validAuthorization(url + "&state=" + "D".repeat(43), origin), false);
  assert.equal(validAuthorization(url + "&extra=1", origin), false);
});

test("a changed authority, path, response, client or missing field is refused", () => {
  for (const changed of [
    url.replace("8837", "8838"),
    url.replace("127.0.0.1", "localhost"),
    url.replace("/auth?", "/other?"),
    url.replace("response_type=code", "response_type=token"),
    url.replace("S256", "plain"),
    url.replace("client_id=omniforge-workbench", "client_id=other"),
    url.replace("scope=openid", "scope=openid+profile"),
    url.replace("prompt=login", "prompt=none"),
    url.slice(0, -1),
  ])
    assert.equal(validAuthorization(changed, origin), false);
  for (const key of query.keys()) {
    const partial = new URL(url);
    partial.searchParams.delete(key);
    assert.equal(validAuthorization(partial.href, origin), false);
  }
});
