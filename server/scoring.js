"use strict";

/**
 * Botprint scoring engine.
 *
 * Turns one signal payload (client signals + server-side observations)
 * into a verdict: botScore 0-100, bot: "good" | "bad" | "suspicious",
 * a confidence value, a stable visitorId, and the list of rules that
 * fired with their weights.
 *
 * Design principles:
 * - No single client signal is trusted. Bots can spoof any one of them,
 *   so the score accumulates weighted evidence and the reasons array
 *   shows exactly what contributed.
 * - Hard tells (webdriver, automation artifacts, software renderers)
 *   carry large weights. Soft heuristics (timezone/language pairing,
 *   missing interaction) carry small weights and can never block alone.
 * - Missing signals lower confidence, not the visitor's standing. A
 *   browser that blocks canvas reads is unusual, not automatically a bot.
 * - Pure function of its input: no I/O, no clock, no randomness. That is
 *   what makes the rule set unit-testable with synthetic fixtures.
 */

const crypto = require("node:crypto");
const baselines = require("./baselines.json");

// Verdict thresholds on the 0-100 score. "bad" needs converging evidence
// (roughly two hard tells, or one hard tell plus supporting signals);
// "suspicious" is the step-up-auth / extra-review band.
const BAD_THRESHOLD = 60;
const SUSPICIOUS_THRESHOLD = 30;

// UA substrings that name an automation or headless runtime outright.
const HEADLESS_UA_TOKENS = [
  "headlesschrome",
  "phantomjs",
  "slimerjs",
  "puppeteer",
  "playwright",
  "selenium",
  "webdriver",
  "bot",
  "crawler",
  "spider",
  "curl/",
  "wget/",
  "python-requests",
  "go-http-client",
];

// Software GL renderers. Real customers' browsers report a GPU; these
// strings mean the pixels were drawn by CPU emulation, typical of
// headless CI and bot containers.
const SOFTWARE_RENDERERS = ["swiftshader", "llvmpipe", "software", "mesa offscreen"];

// A few timezone -> expected primary-language pairings for the soft
// mismatch heuristic. Deliberately tiny and low-weight: people travel,
// use VPNs, and set their OS language freely, so this may only nudge.
const TIMEZONE_LANGUAGES = {
  "Asia/Tokyo": ["ja"],
  "Asia/Seoul": ["ko"],
  "Asia/Shanghai": ["zh"],
  "Europe/Berlin": ["de"],
  "Europe/Paris": ["fr"],
  "Europe/Madrid": ["es"],
  "America/Sao_Paulo": ["pt"],
  "Europe/Moscow": ["ru"],
};

function asRecord(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function lower(value) {
  return typeof value === "string" ? value.toLowerCase() : "";
}

// The visitorId hashes only the stable subset of signals: values that
// survive across visits from the same browser on the same machine.
// Volatile signals (interaction timing, window size) are excluded so the
// ID does not churn between page loads.
function computeVisitorId(signals) {
  const screen = asRecord(signals.screen);
  const webgl = asRecord(signals.webgl);
  const stable = [
    signals.canvasHash || "",
    webgl.hash || "",
    signals.audioHash || "",
    signals.platform || "",
    screen.width || "",
    screen.height || "",
    screen.colorDepth || "",
    signals.timezone || "",
    signals.hardwareConcurrency || "",
    Array.isArray(signals.languages) ? signals.languages[0] || "" : "",
    Array.isArray(signals.fonts) ? signals.fonts.join(",") : "",
  ].join("|");
  return crypto.createHash("sha256").update(stable).digest("hex").slice(0, 32);
}

// Confidence reflects how much of the expected signal surface was
// actually readable. A verdict from 3 signals deserves less trust than
// one from 15, whichever way it points.
function computeConfidence(signals, server) {
  const probes = [
    signals.webdriver !== null && signals.webdriver !== undefined,
    typeof signals.userAgent === "string" && signals.userAgent.length > 0,
    Array.isArray(signals.languages) && signals.languages.length > 0,
    typeof signals.platform === "string" && signals.platform.length > 0,
    typeof signals.hardwareConcurrency === "number",
    asRecord(signals.screen).width > 0,
    typeof signals.timezone === "string" && signals.timezone.length > 0,
    typeof signals.canvasHash === "string" && signals.canvasHash.length > 0,
    typeof asRecord(signals.webgl).renderer === "string",
    Array.isArray(signals.fonts),
    asRecord(signals.plugins).count !== null &&
      asRecord(signals.plugins).count !== undefined,
    asRecord(signals.interaction).observedMs > 0,
    typeof server.userAgent === "string" && server.userAgent.length > 0,
  ];
  const present = probes.filter(Boolean).length;
  return Math.round((present / probes.length) * 100) / 100;
}

/**
 * Score one check.
 * @param {object} signals client-collected signals (untrusted)
 * @param {object} server server-side observations {userAgent, acceptLanguage, ip, headers}
 * @returns {{botScore:number, bot:string, confidence:number, visitorId:string, reasons:Array}}
 */
function scoreSignals(rawSignals, rawServer) {
  const signals = asRecord(rawSignals);
  const server = asRecord(rawServer);
  const reasons = [];
  let score = 0;

  function fire(rule, weight, detail) {
    score += weight;
    reasons.push({ rule, weight, detail });
  }

  const ua = lower(signals.userAgent) || lower(server.userAgent);
  const serverUa = lower(server.userAgent);
  const platform = lower(signals.platform);
  const webgl = asRecord(signals.webgl);
  const renderer = lower(webgl.renderer);
  const screen = asRecord(signals.screen);
  const plugins = asRecord(signals.plugins);
  const interaction = asRecord(signals.interaction);
  const languages = Array.isArray(signals.languages) ? signals.languages : null;
  const artifacts = Array.isArray(signals.artifacts) ? signals.artifacts : [];

  const isDesktopUa =
    ua.includes("windows") || ua.includes("macintosh") || ua.includes("x11") || ua.includes("linux");
  const isMobileUa = ua.includes("mobile") || ua.includes("android") || ua.includes("iphone");

  // Rule: navigator.webdriver. The spec'd automation flag. Browsers set it
  // when driven by WebDriver; honest automation leaves it on. Weight is
  // high but below the block threshold: one flag can be a false positive
  // on developer machines, so we ask for corroboration.
  if (signals.webdriver === true) {
    fire("webdriver", 45, "navigator.webdriver is true");
  }

  // Rule: automation artifacts leaked into the page (PhantomJS, Nightmare,
  // Selenium, ChromeDriver $cdc_ properties). Frameworks that hide
  // webdriver often still leak one of these.
  if (artifacts.length > 0) {
    fire(
      "automation_artifacts",
      40,
      "Automation artifacts present: " + artifacts.slice(0, 5).join(", ")
    );
  }

  // Rule: headless/automation tokens in the user agent, checked against
  // both the client-reported UA and the header the server actually saw.
  // A mismatch between the two is itself recorded by the next rule.
  const uaToken = HEADLESS_UA_TOKENS.find(
    (token) => ua.includes(token) || serverUa.includes(token)
  );
  if (uaToken) {
    fire("headless_user_agent", 35, "User agent contains automation token: " + uaToken);
  }

  // Rule: client UA differs from the UA header. The snippet reads
  // navigator.userAgent; the server reads the header. They should agree.
  // Disagreement means one side was doctored after the fact.
  if (
    typeof signals.userAgent === "string" &&
    typeof server.userAgent === "string" &&
    signals.userAgent !== server.userAgent
  ) {
    fire("ua_header_mismatch", 20, "navigator.userAgent differs from the User-Agent header");
  }

  // Rule: software WebGL renderer. SwiftShader/llvmpipe mean no real GPU,
  // the default in headless Chrome and most bot containers.
  const softwareRenderer = SOFTWARE_RENDERERS.find((name) => renderer.includes(name));
  if (softwareRenderer) {
    fire("software_renderer", 30, "WebGL renderer is software: " + webgl.renderer);
  }

  // Rule: WebGL unavailable entirely. Rare on real desktops; common in
  // stripped-down automation builds. Moderate weight because some privacy
  // setups disable WebGL deliberately.
  if (webgl.renderer === null && webgl.vendor === null && webgl.hash === null) {
    fire("webgl_missing", 10, "WebGL context unavailable");
  }

  // Rule: canvas hash matches the known-headless baseline list. Headless
  // stacks rasterize identically across machines, so their hashes cluster
  // on a few values real hardware rarely produces.
  if (
    typeof signals.canvasHash === "string" &&
    baselines.canvasHashes.includes(signals.canvasHash)
  ) {
    fire("canvas_baseline_match", 25, "Canvas hash matches a known headless baseline");
  }

  // Rule: UA/platform mismatch. The UA claims one OS family while
  // navigator.platform (or client hints) reports another. Spoofed UAs
  // routinely forget to fix the platform string.
  const hintsPlatform = lower(asRecord(signals.clientHints).platform);
  const platformFamily = platform.includes("win")
    ? "windows"
    : platform.includes("mac")
      ? "macos"
      : platform.includes("linux") || platform.includes("x11")
        ? "linux"
        : platform.includes("android")
          ? "android"
          : platform.includes("iphone") || platform.includes("ipad")
            ? "ios"
            : "";
  const uaFamily = ua.includes("windows")
    ? "windows"
    : ua.includes("macintosh") || ua.includes("mac os")
      ? "macos"
      : ua.includes("android")
        ? "android"
        : ua.includes("iphone") || ua.includes("ipad")
          ? "ios"
          : ua.includes("linux") || ua.includes("x11")
            ? "linux"
            : "";
  if (platformFamily && uaFamily && platformFamily !== uaFamily) {
    fire(
      "ua_platform_mismatch",
      25,
      "UA claims " + uaFamily + " but platform reports " + platformFamily
    );
  } else if (
    hintsPlatform &&
    uaFamily &&
    !hintsPlatform.includes(uaFamily === "macos" ? "mac" : uaFamily)
  ) {
    fire(
      "ua_platform_mismatch",
      25,
      "Client hints platform " + hintsPlatform + " disagrees with UA family " + uaFamily
    );
  }

  // Rule: no languages. Every real browser ships at least one preferred
  // language; empty arrays appear in minimal automation profiles.
  if (!languages || languages.length === 0) {
    fire("languages_missing", 15, "navigator.languages is empty");
  }

  // Rule: Accept-Language header missing while the client claims
  // languages. Real browsers always send the header; hand-rolled HTTP
  // clients often forget it.
  if (
    languages &&
    languages.length > 0 &&
    (server.acceptLanguage === null || server.acceptLanguage === undefined || server.acceptLanguage === "")
  ) {
    fire("accept_language_missing", 10, "Accept-Language header absent");
  }

  // Rule: zero plugins under a desktop UA. Desktop Chrome/Firefox report
  // the built-in PDF plugin at minimum; headless builds report none.
  // Mobile UAs are exempt: mobile browsers legitimately have no plugins.
  if (isDesktopUa && !isMobileUa && plugins.count === 0) {
    fire("plugins_missing_desktop", 15, "Desktop UA with zero plugins");
  }

  // Rule: impossible screen geometry. Zero/negative dimensions, or a
  // window larger than the screen that contains it, cannot come from a
  // real display stack.
  const geometryBad =
    (typeof screen.width === "number" && screen.width <= 0) ||
    (typeof screen.height === "number" && screen.height <= 0) ||
    (typeof screen.innerWidth === "number" &&
      typeof screen.width === "number" &&
      screen.innerWidth > screen.width + 50) ||
    (typeof screen.innerHeight === "number" &&
      typeof screen.height === "number" &&
      screen.innerHeight > screen.height + 50);
  if (geometryBad) {
    fire("screen_geometry_impossible", 20, "Screen/window geometry is impossible");
  }

  // Rule: window.chrome missing under a Chrome UA. Real Chrome always
  // exposes the chrome object; several headless modes do not.
  if (ua.includes("chrome/") && signals.chromeObject === false) {
    fire("chrome_object_missing", 15, "Chrome UA without window.chrome");
  }

  // Rule: hardwareConcurrency missing or zero. Every shipping browser
  // reports at least 1 logical core.
  if (
    signals.hardwareConcurrency === null ||
    signals.hardwareConcurrency === undefined ||
    signals.hardwareConcurrency === 0
  ) {
    fire("hardware_concurrency_missing", 5, "hardwareConcurrency not reported");
  }

  // Rule: near-empty font set on a desktop UA. Bot containers ship a
  // handful of fonts; real desktops match most of the probe list.
  if (isDesktopUa && Array.isArray(signals.fonts) && signals.fonts.length <= 1) {
    fire("fonts_sparse", 10, "Only " + signals.fonts.length + " probe fonts detected");
  }

  // Rule (soft): timezone/language mismatch. A Tokyo timezone with only
  // German languages is possible (travel, VPN, expats), so this is a
  // nudge that can never block on its own.
  const expectedLangs = TIMEZONE_LANGUAGES[signals.timezone];
  if (expectedLangs && languages && languages.length > 0) {
    const primary = lower(languages[0]).split("-")[0];
    if (!expectedLangs.includes(primary)) {
      fire(
        "timezone_language_mismatch",
        8,
        "Timezone " + signals.timezone + " usually pairs with " + expectedLangs.join("/") + ", got " + primary
      );
    }
  }

  // Rule (soft): no human interaction observed. If the page watched for a
  // while and saw no pointer, key, or touch activity before the check,
  // the "visitor" may be a script. Soft because a fast human on a
  // pre-filled form can look the same; the observation window matters.
  if (
    typeof interaction.observedMs === "number" &&
    interaction.observedMs >= 3000 &&
    interaction.firstInteractionMs === null &&
    (interaction.mouseMoves || 0) === 0 &&
    (interaction.keyPresses || 0) === 0 &&
    (interaction.touches || 0) === 0
  ) {
    fire("no_interaction", 8, "No interaction observed in " + interaction.observedMs + "ms window");
  }

  // Rule (soft): inhumanly fast first interaction. A first input within
  // ~50ms of load means the form was filled by script, not by a person
  // reading the page.
  if (
    typeof interaction.firstInteractionMs === "number" &&
    interaction.firstInteractionMs < 50 &&
    (interaction.keyPresses || 0) > 0
  ) {
    fire(
      "interaction_too_fast",
      8,
      "First keypress " + interaction.firstInteractionMs + "ms after load"
    );
  }

  score = Math.min(100, score);
  const bot = score >= BAD_THRESHOLD ? "bad" : score >= SUSPICIOUS_THRESHOLD ? "suspicious" : "good";

  return {
    botScore: score,
    bot,
    confidence: computeConfidence(signals, server),
    visitorId: computeVisitorId(signals),
    reasons,
  };
}

module.exports = { scoreSignals, computeVisitorId, BAD_THRESHOLD, SUSPICIOUS_THRESHOLD };
