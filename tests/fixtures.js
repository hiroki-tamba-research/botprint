"use strict";

// Synthetic signal fixtures. Each one models a visitor class the scorer
// must tell apart. They are deliberately boring: a fixture should differ
// from the clean baseline in exactly the way its name says, so a failing
// test points at one rule.

const CLEAN_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

function cleanDesktop() {
  return {
    webdriver: false,
    userAgent: CLEAN_UA,
    clientHints: { platform: "Windows", mobile: false, brands: ["Chromium/120", "Google Chrome/120"] },
    languages: ["en-US", "en"],
    language: "en-US",
    platform: "Win32",
    hardwareConcurrency: 8,
    deviceMemory: 8,
    screen: {
      width: 1920, height: 1080, availWidth: 1920, availHeight: 1040,
      colorDepth: 24, innerWidth: 1280, innerHeight: 800, devicePixelRatio: 1,
    },
    timezone: "America/New_York",
    timezoneOffset: 300,
    canvasHash: "a1b2c3d4",
    webgl: {
      vendor: "Google Inc. (NVIDIA)",
      renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
      hash: "gpu3060",
    },
    audioHash: "audio123",
    fonts: ["Arial", "Georgia", "Verdana", "Times New Roman", "Courier New", "Segoe UI"],
    plugins: { count: 5, mimeTypes: 2, names: ["PDF Viewer", "Chrome PDF Viewer"] },
    touch: { maxTouchPoints: 0, touchEvent: false },
    chromeObject: true,
    artifacts: [],
    interaction: {
      firstInteractionMs: 2400, mouseMoves: 42, moveSpread: 3800,
      keyPresses: 12, touches: 0, observedMs: 6000,
    },
  };
}

function cleanServer() {
  return { userAgent: CLEAN_UA, acceptLanguage: "en-US,en;q=0.9", ip: "203.0.113.10", headers: ["host", "user-agent", "accept-language"] };
}

function variant(mutate) {
  const signals = cleanDesktop();
  mutate(signals);
  return signals;
}

module.exports = { CLEAN_UA, cleanDesktop, cleanServer, variant };
