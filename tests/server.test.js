"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { server, MAX_BODY_BYTES } = require("../server/server");
const { cleanDesktop, CLEAN_UA } = require("./fixtures");

let base;

test.before(async () => {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = "http://127.0.0.1:" + server.address().port;
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

async function check(signals, headers) {
  const res = await fetch(base + "/v1/check", {
    method: "POST",
    headers: Object.assign(
      { "Content-Type": "application/json", "User-Agent": CLEAN_UA, "Accept-Language": "en-US,en;q=0.9" },
      headers || {}
    ),
    body: JSON.stringify({ signals }),
  });
  return { status: res.status, body: await res.json() };
}

test("demo page is served at /", async () => {
  const res = await fetch(base + "/");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(html.includes("Botprint demo checkout"));
  assert.ok(html.includes("/botprint.js"));
});

test("client snippet is served", async () => {
  const res = await fetch(base + "/botprint.js");
  assert.equal(res.status, 200);
  const js = await res.text();
  assert.ok(js.includes("Botprint"));
});

test("healthz answers ok", async () => {
  const res = await fetch(base + "/healthz");
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
});

test("clean fixture verdicts good over HTTP", async () => {
  const { status, body } = await check(cleanDesktop());
  assert.equal(status, 200);
  assert.equal(body.bot, "good");
  assert.equal(body.botScore, 0);
  assert.match(body.visitorId, /^[0-9a-f]{32}$/);
});

test("bot fixture verdicts bad over HTTP", async () => {
  const signals = cleanDesktop();
  signals.webdriver = true;
  signals.artifacts = ["cdc"];
  signals.webgl = { vendor: "Google Inc. (Google)", renderer: "ANGLE (SwiftShader)", hash: "swift" };
  const { status, body } = await check(signals);
  assert.equal(status, 200);
  assert.equal(body.bot, "bad");
  assert.ok(body.reasons.length >= 3);
});

test("empty JSON body scores without crashing", async () => {
  const res = await fetch(base + "/v1/check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(typeof body.botScore, "number");
});

test("malformed JSON returns 400 and the server stays up", async () => {
  const res = await fetch(base + "/v1/check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{not json",
  });
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.error, "invalid_json");
  // The very next request must still work: a 400 is not a crash.
  const after = await check(cleanDesktop());
  assert.equal(after.status, 200);
  assert.equal(after.body.bot, "good");
});

test("oversized payload returns 413", async () => {
  const res = await fetch(base + "/v1/check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ signals: { padding: "x".repeat(MAX_BODY_BYTES + 1024) } }),
  });
  assert.equal(res.status, 413);
  const body = await res.json();
  assert.equal(body.error, "payload_too_large");
});

test("unknown route returns 404 JSON", async () => {
  const res = await fetch(base + "/nope");
  assert.equal(res.status, 404);
  assert.equal((await res.json()).error, "not_found");
});

test("GET on /v1/check is not a check", async () => {
  const res = await fetch(base + "/v1/check");
  assert.equal(res.status, 404);
});
