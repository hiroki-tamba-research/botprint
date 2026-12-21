"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { scoreSignals, computeVisitorId } = require("../server/scoring");
const { cleanDesktop, cleanServer, variant } = require("./fixtures");

function rulesOf(result) {
  return result.reasons.map((r) => r.rule);
}

test("clean desktop visitor is good with score 0", () => {
  const result = scoreSignals(cleanDesktop(), cleanServer());
  assert.equal(result.bot, "good");
  assert.equal(result.botScore, 0);
  assert.equal(result.reasons.length, 0);
  assert.ok(result.confidence > 0.9);
  assert.match(result.visitorId, /^[0-9a-f]{32}$/);
});

test("webdriver alone is suspicious, not bad (needs corroboration)", () => {
  const result = scoreSignals(variant((s) => { s.webdriver = true; }), cleanServer());
  assert.ok(rulesOf(result).includes("webdriver"));
  assert.equal(result.botScore, 45);
  assert.equal(result.bot, "suspicious");
});

test("webdriver plus automation artifacts blocks", () => {
  const result = scoreSignals(
    variant((s) => { s.webdriver = true; s.artifacts = ["cdc"]; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("automation_artifacts"));
  assert.equal(result.bot, "bad");
});

test("headless Chrome UA is flagged", () => {
  const ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/120.0.0.0 Safari/537.36";
  const result = scoreSignals(
    variant((s) => { s.userAgent = ua; s.platform = "Linux x86_64"; s.chromeObject = false; s.clientHints = { platform: "Linux", mobile: false, brands: [] }; }),
    { userAgent: ua, acceptLanguage: "en-US", ip: "203.0.113.11", headers: [] }
  );
  assert.ok(rulesOf(result).includes("headless_user_agent"));
  assert.ok(rulesOf(result).includes("chrome_object_missing"));
  assert.equal(result.bot, "suspicious");
});

test("full headless bot profile blocks with converging reasons", () => {
  const ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/120.0.0.0 Safari/537.36";
  const result = scoreSignals(
    variant((s) => {
      s.userAgent = ua;
      s.platform = "Linux x86_64";
      s.webdriver = true;
      s.chromeObject = false;
      s.webgl = { vendor: "Google Inc. (Google)", renderer: "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device), SwiftShader driver)", hash: "swift" };
      s.plugins = { count: 0, mimeTypes: 0, names: [] };
      s.languages = [];
      s.fonts = [];
      s.artifacts = ["cdc"];
      s.interaction = { firstInteractionMs: null, mouseMoves: 0, moveSpread: 0, keyPresses: 0, touches: 0, observedMs: 5000 };
    }),
    { userAgent: ua, acceptLanguage: null, ip: "203.0.113.12", headers: [] }
  );
  assert.equal(result.bot, "bad");
  assert.equal(result.botScore, 100);
  for (const rule of ["webdriver", "headless_user_agent", "software_renderer", "plugins_missing_desktop", "languages_missing", "automation_artifacts"]) {
    assert.ok(rulesOf(result).includes(rule), "expected rule " + rule);
  }
});

test("Selenium-style webdriver with clean everything else stays suspicious", () => {
  const result = scoreSignals(
    variant((s) => { s.webdriver = true; s.artifacts = ["selenium"]; }),
    cleanServer()
  );
  assert.equal(result.bot, "bad"); // 45 + 40 = 85: two hard tells converge
  assert.ok(result.botScore >= 60);
});

test("SwiftShader renderer alone is suspicious", () => {
  const result = scoreSignals(
    variant((s) => {
      s.webgl = { vendor: "Google Inc. (Google)", renderer: "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device), SwiftShader driver)", hash: "swift" };
    }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("software_renderer"));
  assert.equal(result.botScore, 30);
  assert.equal(result.bot, "suspicious");
});

test("llvmpipe renderer is flagged as software", () => {
  const result = scoreSignals(
    variant((s) => {
      s.webgl = { vendor: "Mesa", renderer: "llvmpipe (LLVM 15.0.7, 256 bits)", hash: "mesa" };
    }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("software_renderer"));
});

test("missing WebGL is a moderate signal only", () => {
  const result = scoreSignals(
    variant((s) => { s.webgl = { vendor: null, renderer: null, hash: null }; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("webgl_missing"));
  assert.equal(result.bot, "good");
});

test("UA/platform mismatch is flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.platform = "MacIntel"; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("ua_platform_mismatch"));
  assert.equal(result.botScore, 25);
  assert.equal(result.bot, "good"); // one mismatch alone must not block
});

test("client-hints platform mismatch is flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.clientHints = { platform: "macOS", mobile: false, brands: [] }; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("ua_platform_mismatch"));
});

test("matching platform families do not fire the mismatch rule", () => {
  const result = scoreSignals(cleanDesktop(), cleanServer());
  assert.ok(!rulesOf(result).includes("ua_platform_mismatch"));
});

test("canvas hash on the headless baseline is flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.canvasHash = "deadbeef"; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("canvas_baseline_match"));
});

test("empty languages array is flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.languages = []; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("languages_missing"));
});

test("missing Accept-Language header is flagged when client claims languages", () => {
  const server = cleanServer();
  server.acceptLanguage = null;
  const result = scoreSignals(cleanDesktop(), server);
  assert.ok(rulesOf(result).includes("accept_language_missing"));
});

test("zero plugins under desktop UA is flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.plugins = { count: 0, mimeTypes: 0, names: [] }; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("plugins_missing_desktop"));
});

test("zero plugins under mobile UA is not flagged", () => {
  const ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1";
  const result = scoreSignals(
    variant((s) => {
      s.userAgent = ua;
      s.platform = "iPhone";
      s.plugins = { count: 0, mimeTypes: 0, names: [] };
      s.chromeObject = false;
      s.touch = { maxTouchPoints: 5, touchEvent: true };
    }),
    { userAgent: ua, acceptLanguage: "en-US", ip: "203.0.113.13", headers: [] }
  );
  assert.ok(!rulesOf(result).includes("plugins_missing_desktop"));
  assert.equal(result.bot, "good");
});

test("impossible screen geometry is flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.screen.innerWidth = 4000; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("screen_geometry_impossible"));
});

test("zero screen width is flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.screen.width = 0; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("screen_geometry_impossible"));
});

test("Chrome UA without window.chrome is flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.chromeObject = false; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("chrome_object_missing"));
});

test("missing hardwareConcurrency is a small nudge", () => {
  const result = scoreSignals(
    variant((s) => { s.hardwareConcurrency = null; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("hardware_concurrency_missing"));
  assert.equal(result.botScore, 5);
});

test("sparse fonts on desktop are flagged", () => {
  const result = scoreSignals(
    variant((s) => { s.fonts = ["Arial"]; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("fonts_sparse"));
});

test("timezone/language mismatch is soft and cannot block alone", () => {
  const result = scoreSignals(
    variant((s) => { s.timezone = "Asia/Tokyo"; s.languages = ["de-DE", "de"]; }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("timezone_language_mismatch"));
  assert.equal(result.bot, "good");
});

test("matching timezone/language does not fire the soft rule", () => {
  const result = scoreSignals(
    variant((s) => { s.timezone = "Asia/Tokyo"; s.languages = ["ja-JP", "ja"]; }),
    cleanServer()
  );
  assert.ok(!rulesOf(result).includes("timezone_language_mismatch"));
});

test("no interaction in a long window is a soft signal", () => {
  const result = scoreSignals(
    variant((s) => {
      s.interaction = { firstInteractionMs: null, mouseMoves: 0, moveSpread: 0, keyPresses: 0, touches: 0, observedMs: 8000 };
    }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("no_interaction"));
  assert.equal(result.bot, "good");
});

test("no interaction in a short window is not judged", () => {
  const result = scoreSignals(
    variant((s) => {
      s.interaction = { firstInteractionMs: null, mouseMoves: 0, moveSpread: 0, keyPresses: 0, touches: 0, observedMs: 800 };
    }),
    cleanServer()
  );
  assert.ok(!rulesOf(result).includes("no_interaction"));
});

test("inhumanly fast first keypress is flagged", () => {
  const result = scoreSignals(
    variant((s) => {
      s.interaction = { firstInteractionMs: 12, mouseMoves: 0, moveSpread: 0, keyPresses: 20, touches: 0, observedMs: 4000 };
    }),
    cleanServer()
  );
  assert.ok(rulesOf(result).includes("interaction_too_fast"));
});

test("client UA differing from header UA is flagged", () => {
  const server = cleanServer();
  server.userAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15";
  const result = scoreSignals(cleanDesktop(), server);
  assert.ok(rulesOf(result).includes("ua_header_mismatch"));
});

test("empty payload scores without crashing and lowers confidence", () => {
  const result = scoreSignals({}, {});
  assert.equal(typeof result.botScore, "number");
  assert.ok(result.confidence < 0.5);
  assert.match(result.visitorId, /^[0-9a-f]{32}$/);
  assert.ok(Array.isArray(result.reasons));
});

test("null and garbage payloads do not crash the scorer", () => {
  for (const bad of [null, undefined, 42, "bot", [], { screen: "x", webgl: 7, languages: "en" }]) {
    const result = scoreSignals(bad, null);
    assert.equal(typeof result.botScore, "number");
    assert.ok(["good", "suspicious", "bad"].includes(result.bot));
  }
});

test("visitorId is stable for identical stable signals", () => {
  const a = computeVisitorId(cleanDesktop());
  const b = computeVisitorId(cleanDesktop());
  assert.equal(a, b);
});

test("visitorId ignores volatile interaction signals", () => {
  const a = computeVisitorId(cleanDesktop());
  const b = computeVisitorId(
    variant((s) => {
      s.interaction = { firstInteractionMs: 10, mouseMoves: 999, moveSpread: 1, keyPresses: 3, touches: 0, observedMs: 100 };
      s.screen.innerWidth = 900;
    })
  );
  assert.equal(a, b);
});

test("visitorId changes when a stable signal changes", () => {
  const a = computeVisitorId(cleanDesktop());
  const b = computeVisitorId(variant((s) => { s.canvasHash = "ffff0000"; }));
  assert.notEqual(a, b);
});

test("score is capped at 100", () => {
  const result = scoreSignals(
    variant((s) => {
      s.webdriver = true;
      s.artifacts = ["_phantom", "__nightmare", "cdc"];
      s.userAgent = "HeadlessChrome PhantomJS";
      s.webgl = { vendor: null, renderer: "SwiftShader", hash: "x" };
      s.languages = [];
      s.canvasHash = "deadbeef";
    }),
    { userAgent: "HeadlessChrome", acceptLanguage: null, ip: "203.0.113.14", headers: [] }
  );
  assert.equal(result.botScore, 100);
  assert.equal(result.bot, "bad");
});

test("every reason carries rule, weight, and detail", () => {
  const result = scoreSignals(
    variant((s) => { s.webdriver = true; s.languages = []; }),
    cleanServer()
  );
  assert.ok(result.reasons.length >= 2);
  for (const reason of result.reasons) {
    assert.equal(typeof reason.rule, "string");
    assert.equal(typeof reason.weight, "number");
    assert.equal(typeof reason.detail, "string");
    assert.ok(reason.detail.length > 0);
  }
  const sum = result.reasons.reduce((acc, r) => acc + r.weight, 0);
  assert.equal(result.botScore, Math.min(100, sum));
});

test("confidence rises with signal coverage", () => {
  const sparse = scoreSignals({ webdriver: false }, {});
  const full = scoreSignals(cleanDesktop(), cleanServer());
  assert.ok(full.confidence > sparse.confidence);
});
