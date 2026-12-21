/**
 * Botprint client snippet.
 *
 * Collects browser signals that distinguish real visitors from automated
 * browsers, hashes the fingerprintable ones on the client, and asks the
 * Botprint server for a verdict.
 *
 * Design rules:
 * - Never throw into the host page. Every collector is wrapped; a failure
 *   becomes a null signal, which the server treats as "unknown", not "bot".
 * - No cookies, no storage, no PII. Raw canvas/audio data never leaves the
 *   browser; only short hashes do.
 * - Non-blocking. Interaction timing is observed passively for a short
 *   window; the verdict promise resolves as soon as the server answers,
 *   with whatever interaction data exists by then.
 *
 * Usage:
 *   const bp = await Botprint.load({ endpoint: "/v1/check" });
 *   const verdict = await bp.check();
 *   if (verdict.bot === "bad") { blockCheckout(); }
 */
(function (global) {
  "use strict";

  // Run one collector, swallowing any error into null. A signal we cannot
  // read is information for the server (some bots break collectors), but it
  // must never become an exception in the host page.
  function safe(fn) {
    try {
      const value = fn();
      return value === undefined ? null : value;
    } catch (err) {
      return null;
    }
  }

  // Small synchronous string hash (FNV-1a, 32-bit). Fingerprint hashes do
  // not need cryptographic strength; they need to be stable across visits
  // from the same browser and cheap to compute.
  function fnv1a(str) {
    let hash = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
      hash ^= str.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193);
    }
    return ("0000000" + (hash >>> 0).toString(16)).slice(-8);
  }

  // Canvas fingerprint: draw text and shapes whose rasterization differs
  // subtly across GPU/driver/font stacks, then hash the pixels. Headless
  // browsers tend to produce a small set of identical hashes, which the
  // server keeps as a baseline list.
  function canvasHash() {
    const canvas = document.createElement("canvas");
    canvas.width = 280;
    canvas.height = 60;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.textBaseline = "top";
    ctx.font = "14px 'Arial'";
    ctx.fillStyle = "#f60";
    ctx.fillRect(125, 1, 62, 20);
    ctx.fillStyle = "#069";
    ctx.fillText("Botprint \u{1F600} fingerprint", 2, 15);
    ctx.fillStyle = "rgba(102, 204, 0, 0.7)";
    ctx.fillText("Botprint \u{1F600} fingerprint", 4, 17);
    ctx.beginPath();
    ctx.arc(50, 30, 20, 0, Math.PI * 2);
    ctx.stroke();
    return fnv1a(canvas.toDataURL());
  }

  // WebGL fingerprint: the unmasked vendor/renderer strings name the GPU
  // stack. Software renderers (SwiftShader, llvmpipe) are a strong headless
  // tell because real checkout customers almost always have a real GPU.
  function webglSignals() {
    const canvas = document.createElement("canvas");
    const gl =
      canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (!gl) return { vendor: null, renderer: null, hash: null };
    let vendor = null;
    let renderer = null;
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    if (ext) {
      vendor = gl.getParameter(ext.UNMASKED_VENDOR_WEBGL);
      renderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
    }
    const params = [
      gl.getParameter(gl.MAX_TEXTURE_SIZE),
      gl.getParameter(gl.MAX_VERTEX_ATTRIBS),
      gl.getParameter(gl.MAX_FRAGMENT_UNIFORM_VECTORS),
      gl.getSupportedExtensions() ? gl.getSupportedExtensions().length : 0,
    ];
    return {
      vendor: vendor || null,
      renderer: renderer || null,
      hash: fnv1a([vendor, renderer].concat(params).join("|")),
    };
  }

  // Audio fingerprint: render a short oscillator graph offline and hash the
  // resulting samples. Guarded hard: some browsers require a user gesture
  // for audio, and a blocked context must degrade to null, not an error.
  function audioHash() {
    const Ctx = global.OfflineAudioContext || global.webkitOfflineAudioContext;
    if (!Ctx) return Promise.resolve(null);
    try {
      const ctx = new Ctx(1, 44100, 44100);
      const osc = ctx.createOscillator();
      osc.type = "triangle";
      osc.frequency.value = 10000;
      const comp = ctx.createDynamicsCompressor();
      osc.connect(comp);
      comp.connect(ctx.destination);
      osc.start(0);
      return ctx
        .startRendering()
        .then(function (buffer) {
          const data = buffer.getChannelData(0);
          let sum = 0;
          for (let i = 4500; i < 5000; i++) sum += Math.abs(data[i]);
          return fnv1a(String(sum));
        })
        .catch(function () {
          return null;
        });
    } catch (err) {
      return Promise.resolve(null);
    }
  }

  // Font probe: measure a test string in a few common fonts against generic
  // fallbacks. A font counts as present when its measured width differs from
  // every fallback width. Bot containers often ship a near-empty font set.
  function fontsProbe() {
    const baseFonts = ["monospace", "sans-serif", "serif"];
    const probeFonts = [
      "Arial",
      "Georgia",
      "Verdana",
      "Times New Roman",
      "Courier New",
      "Comic Sans MS",
      "Impact",
      "Segoe UI",
      "Roboto",
      "Helvetica Neue",
    ];
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    const testString = "mmmmmmmmmmlli";
    const widths = {};
    for (const base of baseFonts) {
      ctx.font = "72px " + base;
      widths[base] = ctx.measureText(testString).width;
    }
    const present = [];
    for (const font of probeFonts) {
      let detected = false;
      for (const base of baseFonts) {
        ctx.font = "72px '" + font + "', " + base;
        if (ctx.measureText(testString).width !== widths[base]) {
          detected = true;
          break;
        }
      }
      if (detected) present.push(font);
    }
    return present;
  }

  // Automation artifacts: globals and properties that automation frameworks
  // leak into the page. Any single one is suggestive; the server weights
  // them together with the other signals instead of trusting one alone.
  function automationArtifacts() {
    const found = [];
    const checks = [
      ["_phantom", function () { return "_phantom" in global || "callPhantom" in global; }],
      ["__nightmare", function () { return "__nightmare" in global; }],
      ["domAutomation", function () { return "domAutomation" in global || "domAutomationController" in global; }],
      ["selenium", function () {
        return (
          "_Selenium_IDE_Recorder" in global ||
          "webdriver" in document ||
          document.documentElement.getAttribute("webdriver") !== null
        );
      }],
      ["cdc", function () {
        // ChromeDriver injects $cdc_ properties on window/document.
        return Object.keys(global).some(function (k) { return k.indexOf("$cdc_") === 0; });
      }],
      ["puppeteer", function () { return "puppeteer" in global; }],
    ];
    for (const pair of checks) {
      if (safe(pair[1]) === true) found.push(pair[0]);
    }
    return found;
  }

  // Interaction timing: bots that fill forms instantly, or never move a
  // pointer, look different from humans. We observe passively from load;
  // check() uses whatever has been seen so far. Mouse-move "entropy" is a
  // crude spread measure: humans produce curved, uneven paths, scripted
  // moves tend to be straight lines or a single jump.
  function createInteractionTracker() {
    const startedAt = Date.now();
    const state = {
      firstInteractionMs: null,
      mouseMoves: 0,
      moveSpread: 0,
      keyPresses: 0,
      touches: 0,
    };
    let lastX = null;
    let lastY = null;
    function mark() {
      if (state.firstInteractionMs === null) {
        state.firstInteractionMs = Date.now() - startedAt;
      }
    }
    safe(function () {
      global.addEventListener(
        "mousemove",
        function (e) {
          mark();
          state.mouseMoves++;
          if (lastX !== null) {
            state.moveSpread +=
              Math.abs(e.clientX - lastX) + Math.abs(e.clientY - lastY);
          }
          lastX = e.clientX;
          lastY = e.clientY;
        },
        { passive: true }
      );
      global.addEventListener("keydown", function () {
        mark();
        state.keyPresses++;
      }, { passive: true });
      global.addEventListener("touchstart", function () {
        mark();
        state.touches++;
      }, { passive: true });
      global.addEventListener("click", mark, { passive: true });
    });
    return {
      snapshot: function () {
        return {
          firstInteractionMs: state.firstInteractionMs,
          mouseMoves: state.mouseMoves,
          moveSpread: Math.round(state.moveSpread),
          keyPresses: state.keyPresses,
          touches: state.touches,
          observedMs: Date.now() - startedAt,
        };
      },
    };
  }

  function collectSyncSignals() {
    const nav = global.navigator || {};
    const webgl = safe(webglSignals) || { vendor: null, renderer: null, hash: null };
    return {
      // navigator.webdriver is the spec'd automation flag. It is the single
      // strongest client signal, and also the easiest for a bot to hide,
      // which is why the server never relies on it alone.
      webdriver: safe(function () { return nav.webdriver === true; }),
      userAgent: safe(function () { return nav.userAgent || null; }),
      clientHints: safe(function () {
        if (!nav.userAgentData) return null;
        return {
          platform: nav.userAgentData.platform || null,
          mobile: nav.userAgentData.mobile === true,
          brands: (nav.userAgentData.brands || []).map(function (b) {
            return b.brand + "/" + b.version;
          }),
        };
      }),
      languages: safe(function () {
        return nav.languages ? Array.prototype.slice.call(nav.languages) : null;
      }),
      language: safe(function () { return nav.language || null; }),
      platform: safe(function () { return nav.platform || null; }),
      hardwareConcurrency: safe(function () {
        return typeof nav.hardwareConcurrency === "number"
          ? nav.hardwareConcurrency
          : null;
      }),
      deviceMemory: safe(function () {
        return typeof nav.deviceMemory === "number" ? nav.deviceMemory : null;
      }),
      screen: safe(function () {
        return {
          width: global.screen ? global.screen.width : null,
          height: global.screen ? global.screen.height : null,
          availWidth: global.screen ? global.screen.availWidth : null,
          availHeight: global.screen ? global.screen.availHeight : null,
          colorDepth: global.screen ? global.screen.colorDepth : null,
          innerWidth: global.innerWidth || null,
          innerHeight: global.innerHeight || null,
          devicePixelRatio: global.devicePixelRatio || null,
        };
      }),
      timezone: safe(function () {
        return Intl.DateTimeFormat().resolvedOptions().timeZone || null;
      }),
      timezoneOffset: safe(function () { return new Date().getTimezoneOffset(); }),
      canvasHash: safe(canvasHash),
      webgl: webgl,
      fonts: safe(fontsProbe),
      plugins: safe(function () {
        return {
          count: nav.plugins ? nav.plugins.length : null,
          mimeTypes: nav.mimeTypes ? nav.mimeTypes.length : null,
          names: nav.plugins
            ? Array.prototype.map.call(nav.plugins, function (p) { return p.name; }).slice(0, 10)
            : null,
        };
      }),
      touch: safe(function () {
        return {
          maxTouchPoints: typeof nav.maxTouchPoints === "number" ? nav.maxTouchPoints : null,
          touchEvent: "ontouchstart" in global,
        };
      }),
      // window.chrome exists in real Chrome; its absence under a Chrome UA
      // is a classic headless inconsistency. The server checks the pairing.
      chromeObject: safe(function () {
        return typeof global.chrome === "object" && global.chrome !== null;
      }),
      artifacts: safe(automationArtifacts) || [],
    };
  }

  function load(options) {
    const opts = options || {};
    const endpoint = opts.endpoint || "/v1/check";
    const tracker = createInteractionTracker();
    // Start the async audio probe immediately so it is ready by check time.
    const audioPromise = audioHash();

    function check(extra) {
      const signals = collectSyncSignals();
      return audioPromise
        .then(function (hash) {
          signals.audioHash = hash;
          signals.interaction = tracker.snapshot();
          if (extra && typeof extra === "object") {
            // Demo/testing hook: let callers override signals (the demo's
            // "simulate bot" toggle uses this). Real integrations omit it.
            Object.assign(signals, extra);
          }
          return fetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ signals: signals }),
            credentials: "omit",
          });
        })
        .then(function (res) {
          return res.json();
        })
        .catch(function () {
          // A failed check must not break checkout. Report "suspicious"
          // with low confidence so the host page decides its own fallback.
          return {
            bot: "suspicious",
            botScore: 50,
            confidence: 0,
            visitorId: null,
            reasons: [{ rule: "check_failed", weight: 0, detail: "Botprint server unreachable" }],
          };
        });
    }

    return Promise.resolve({ check: check });
  }

  global.Botprint = { load: load };
})(typeof window !== "undefined" ? window : this);
